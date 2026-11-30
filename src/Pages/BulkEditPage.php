<?php
declare(strict_types=1);

namespace Quasar\Pages;

use Quasar\Ai\LlmException;
use Quasar\Ai\LlmFactory;
use Quasar\Ai\Usage;
use Quasar\BulkEdit\BulkEditAi;
use Quasar\BulkEdit\BulkEditor;
use Quasar\Controllers\Page;
use Quasar\Core\HttpException;
use Quasar\Core\Log;
use Quasar\Core\Session;

/**
 * Edición en bloque con lenguaje natural (solo administradores, modules/bulk_edit.json): se elige una tabla
 * cualquiera de la BD, se describe el cambio («desactiva los clientes sin actividad desde 2024 que no sean VIP»),
 * la IA propone la condición y los valores nuevos, se revisa la vista previa fila a fila y solo al confirmar se
 * escribe. Cada edición queda en bulk_edits y se puede deshacer. Ver BulkEditor.
 *
 * La propuesta en curso (filas y valores ya calculados) vive en la sesión: el navegador no envía SQL ni valores.
 */
final class BulkEditPage extends Page
{
    private const SESSION = 'bulk_edit';
    private const MAX_PHRASE = 1000;
    private const PREVIEW_ROWS = 200;
    private const HISTORY = 20;

    public function index(): void
    {
        $this->requireAdmin();
        $editor = $this->editor();
        $draft = Session::get(self::SESSION);
        $this->view([
            'tables' => $editor->editableTables(),
            'draft' => is_array($draft) ? $draft : null,
            'last' => (array) Session::get(self::SESSION . '_last', []),
            'previewRows' => self::PREVIEW_ROWS,
            'history' => $this->app->db->fetchAll(
                'SELECT b.id, b.created_at, b.table_name, b.prompt, b.explanation, b.statement, b.row_count, b.undone_at,
                        u.name AS user_name, w.name AS undone_name
                 FROM bulk_edits b LEFT JOIN users u ON u.id = b.user_id LEFT JOIN users w ON w.id = b.undone_by
                 ORDER BY b.id DESC LIMIT ' . self::HISTORY
            ),
            'aiEnabled' => LlmFactory::enabled((array) ($this->app->config['ai'] ?? [])),
        ]);
    }

    /** POST table, q: la IA propone la edición y se calcula la vista previa. */
    public function actionPropose(): void
    {
        $this->requireAdmin();
        $this->requirePost();
        $table = (string) $this->param('table', '');
        $phrase = trim((string) preg_replace('/\s+/u', ' ', (string) $this->param('q', '')));
        $editor = $this->editor();
        if (!$editor->isEditable($table)) {
            $this->back('error', $this->text('no_table'));
        }
        if ($phrase === '' || mb_strlen($phrase) > self::MAX_PHRASE) {
            $this->back('error', $this->text('ask.empty'));
        }
        // Lo último que se ha pedido, para no tener que volver a escribirlo si falla
        Session::set(self::SESSION . '_last', ['table' => $table, 'q' => $phrase]);
        Session::remove(self::SESSION);

        $ai = (array) ($this->app->config['ai'] ?? []);
        if (!LlmFactory::enabled($ai)) {
            throw new HttpException(404);
        }
        $user = $this->user();
        $usage = new Usage($this->app->db, $ai);
        if ($usage->state()['state'] === 'blocked') {
            $this->back('error', $this->t('ai.limit_reached'));
        }
        if ($usage->userOverRate($user->id())) {
            $this->back('error', $this->t('ai.too_many'));
        }
        @set_time_limit(180);
        $cfg = $this->config();
        $model = (string) ($cfg['model'] ?? 'claude-sonnet-5-5');
        $provider = LlmFactory::make([
            'model' => $model,
            'effort' => $cfg['effort'] ?? 'medium',
            'timeout' => (int) ($cfg['timeout_ai'] ?? 120),
        ] + $ai);
        $prompt = new BulkEditAi($editor->schema(), $table, $editor->editableColumns($table), $this->app->lang->locale());
        $system = $prompt->system();
        $log = ['user_id' => $user->id(), 'module' => $this->module->name, 'provider' => $provider->name(), 'model' => $model, 'prompt' => "$table: $phrase"];

        $retry = null;
        for ($attempt = 1; $attempt <= 2; $attempt++) {
            $start = hrtime(true);
            try {
                $response = $provider->complete($system, $prompt->userMessage($phrase, new \DateTimeImmutable('now'), $retry), $prompt->responseSchema());
            } catch (LlmException $e) {
                Log::error('Edición en bloque IA: {error}', ['error' => $e->getMessage()]);
                $usage->log($log + ['status' => 'error', 'result' => $e->getMessage(), 'duration_ms' => self::ms($start)], $e->usage);
                $this->back('error', $this->t('ai.error'));
            }
            $data = $response->data ?? ['understood' => false];
            $changes = array_values(array_filter((array) ($data['changes'] ?? []), 'is_array'));
            $where = trim((string) ($data['where'] ?? ''));
            $note = is_string($data['note'] ?? null) && trim($data['note']) !== '' ? trim($data['note']) : null;
            if (empty($data['understood']) || $where === '' || $changes === []) {
                $usage->log($log + ['status' => 'not_understood', 'result' => $note, 'duration_ms' => self::ms($start)], $response);
                $this->back('warning', $note ?? $this->text('not_understood'));
            }
            $preview = $editor->preview($table, $where, $changes);
            $usage->log($log + [
                'status' => $preview['error'] === null ? 'ok' : 'error',
                'result' => $preview['statement'] . ($preview['error'] !== null ? "\n-- {$preview['error']}" : ''),
                'duration_ms' => self::ms($start),
            ], $response);
            if ($preview['error'] !== null) {
                Log::notice('Edición en bloque IA: propuesta rechazada ({error})', ['error' => $preview['error'], 'sql' => $preview['statement'], 'attempt' => $attempt]);
                $retry = ['statement' => $preview['statement'], 'error' => $preview['error']];
                continue;
            }
            if ($preview['matched'] > $editor->maxRows()) {
                $this->back('error', $this->text('too_many', ['max' => (string) $editor->maxRows()]));
            }
            Session::set(self::SESSION, [
                'table' => $table,
                'prompt' => $phrase,
                'explanation' => trim((string) ($data['explanation'] ?? '')),
                'note' => $note,
                'statement' => $preview['statement'],
                'matched' => $preview['matched'],
                'columns' => array_values(array_unique(array_map(static fn ($c) => (string) ($c['column'] ?? ''), $changes))),
                'rows' => $preview['rows'],
                'pk' => $editor->primaryKey($table),
                'label' => $editor->labelColumn($table),
            ]);
            $this->app->redirect($this->pageUrl());
        }
        $this->back('error', $this->text('failed'));
    }

    /** POST: aplica la edición en curso. */
    public function actionApply(): void
    {
        $this->requireAdmin();
        $this->requirePost();
        @set_time_limit(300);
        $draft = Session::get(self::SESSION);
        if (!is_array($draft) || $draft['rows'] === []) {
            $this->back('error', $this->text('no_draft'));
        }
        $user = $this->user();
        try {
            $result = $this->editor()->apply($draft['table'], $draft['rows']);
        } catch (\Throwable $e) {
            Log::error('Edición en bloque: {table}: {error}', ['table' => $draft['table'], 'error' => $e->getMessage(), 'sql' => $draft['statement']]);
            $this->back('error', $this->text('flash.error', ['error' => $e->getMessage()]));
        }
        $applied = count($result['applied']);
        if ($applied > 0) {
            $id = $this->app->db->insert('bulk_edits', [
                'user_id' => $user->id(),
                'table_name' => $draft['table'],
                'prompt' => mb_substr($draft['prompt'], 0, 1000),
                'explanation' => $draft['explanation'],
                'statement' => $draft['statement'],
                'row_count' => $applied,
                'changes' => json_encode(['pk' => $draft['pk'], 'rows' => $result['applied']], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
            ]);
            Log::info('Edición en bloque {id}: {rows} filas de {table}', ['id' => $id, 'rows' => $applied, 'table' => $draft['table'], 'skipped' => $result['skipped'], 'sql' => $draft['statement']]);
        }
        Session::remove(self::SESSION);
        Session::remove(self::SESSION . '_last');
        $message = $this->text('flash.applied', ['n' => (string) $applied, 'table' => $draft['table']]);
        if ($result['skipped'] > 0) {
            $message .= ' ' . $this->text('flash.skipped', ['n' => (string) $result['skipped']]);
        }
        $this->back($result['skipped'] > 0 ? 'warning' : 'success', $message);
    }

    /** POST: descarta la edición en curso. */
    public function actionDiscard(): void
    {
        $this->requireAdmin();
        $this->requirePost();
        Session::remove(self::SESSION);
        $this->back('success', $this->text('flash.discarded'));
    }

    /** POST id: deshace una edición (las filas que siguen con el valor que dejó). */
    public function actionUndo(): void
    {
        $this->requireAdmin();
        $this->requirePost();
        $row = $this->app->db->fetch('SELECT * FROM bulk_edits WHERE id = ?', [(int) $this->param('id', '0')]);
        if ($row === null || $row['undone_at'] !== null) {
            $this->back('error', $this->text('flash.not_undoable'));
        }
        $changes = json_decode((string) $row['changes'], true);
        $editor = $this->editor();
        if (!is_array($changes) || !$editor->isEditable((string) $row['table_name']) || ($changes['pk'] ?? null) !== $editor->primaryKey((string) $row['table_name'])) {
            $this->back('error', $this->text('flash.not_undoable'));
        }
        try {
            $result = $editor->undo((string) $row['table_name'], (array) ($changes['rows'] ?? []));
        } catch (\Throwable $e) {
            Log::error('Edición en bloque: deshacer {id}: {error}', ['id' => $row['id'], 'error' => $e->getMessage()]);
            $this->back('error', $this->text('flash.error', ['error' => $e->getMessage()]));
        }
        $this->app->db->query('UPDATE bulk_edits SET undone_at = NOW(), undone_by = ? WHERE id = ?', [$this->user()->id(), $row['id']]);
        Log::info('Edición en bloque {id} deshecha: {rows} filas de {table}', ['id' => $row['id'], 'rows' => count($result['applied']), 'table' => $row['table_name'], 'skipped' => $result['skipped']]);
        $message = $this->text('flash.undone', ['n' => (string) count($result['applied'])]);
        if ($result['skipped'] > 0) {
            $message .= ' ' . $this->text('flash.undo_skipped', ['n' => (string) $result['skipped']]);
        }
        $this->back($result['skipped'] > 0 ? 'warning' : 'success', $message);
    }

    // ---------------------------------------------------------------- piezas

    private function requireAdmin(): void
    {
        if (!$this->user()->isAdmin()) {
            throw new HttpException(403);
        }
    }

    private function back(string $type, string $message): never
    {
        $this->flash($type, $message);
        $this->app->redirect($this->pageUrl());
    }

    private function config(): array
    {
        return (array) ($this->app->config['bulk_edit'] ?? []);
    }

    private function editor(): BulkEditor
    {
        return new BulkEditor($this->app->db, $this->config(), $this->app->modules());
    }

    private static function ms(int $start): int
    {
        return (int) ((hrtime(true) - $start) / 1_000_000);
    }
}
