<?php
/**
 * Edición en bloque: petición (tabla y frase), vista previa de los cambios con confirmación e historial con deshacer.
 *
 * @var \Quasar\Core\View $this
 * @var \Quasar\Core\Module $module
 * @var array<string,string> $tables tablas editables => nombre
 * @var ?array $draft edición en curso (sesión): table, prompt, explanation, note, statement, matched, columns, rows, pk, label
 * @var array $last última petición (table, q) para volver a rellenar el formulario
 * @var int $previewRows filas que se muestran en la vista previa
 * @var list<array> $history últimas ediciones
 * @var bool $aiEnabled
 */
$value = static fn (?string $v) => $v === null ? null : (mb_strlen($v) > 120 ? mb_substr($v, 0, 120) . '…' : $v);
$selected = $draft['table'] ?? $last['table'] ?? '';
$phrase = $draft['prompt'] ?? $last['q'] ?? '';
?>
<div class="qs-builder qs-bulk">
  <form method="post" action="<?= $this->e($module->url(['a' => 'propose'])) ?>" class="qs-builder-ask"
        data-busy="<?= $this->e($this->t('ask.working')) ?>">
    <?= $this->csrfField() ?>
    <p class="qs-builder-intro"><?= $this->icon('wand-sparkles') ?> <?= $this->e($this->t('intro')) ?></p>
    <label class="qs-field">
      <span><?= $this->e($this->t('ask.table')) ?></span>
      <select class="qs-input" name="table" required>
        <option value=""><?= $this->e($this->t('ask.choose')) ?></option>
        <?php foreach ($tables as $name => $label): ?>
          <option value="<?= $this->e($name) ?>"<?= $name === $selected ? ' selected' : '' ?>><?= $this->e($label) ?></option>
        <?php endforeach ?>
      </select>
    </label>
    <label class="qs-field">
      <span><?= $this->e($this->t('ask.label')) ?></span>
      <textarea class="qs-input" name="q" rows="3" maxlength="1000" required placeholder="<?= $this->e($this->t('ask.placeholder')) ?>"><?= $this->e($phrase) ?></textarea>
    </label>
    <div>
      <button type="submit" class="qs-btn qs-btn-primary"<?= $aiEnabled ? '' : ' disabled' ?>><?= $this->icon('sparkles') ?> <?= $this->e($this->t('ask.submit')) ?></button>
    </div>
  </form>

  <?php if ($draft !== null): ?>
    <?php $n = count($draft['rows']); ?>
    <section class="qs-builder-draft">
      <header class="qs-builder-head">
        <span class="qs-builder-icon"><?= $this->icon('table-properties') ?></span>
        <div>
          <h2><?= $this->e($tables[$draft['table']] ?? $draft['table']) ?></h2>
          <p class="qs-muted">«<?= $this->e($draft['prompt']) ?>»</p>
        </div>
      </header>

      <?php if ($draft['explanation'] !== ''): ?>
        <div class="qs-builder-note"><?= $this->icon('sparkles') ?> <span><?= $this->e($draft['explanation']) ?></span></div>
      <?php endif ?>
      <?php if ($draft['note'] !== null): ?>
        <div class="qs-builder-note qs-bulk-warn"><?= $this->icon('triangle-alert') ?> <span><?= $this->e($draft['note']) ?></span></div>
      <?php endif ?>

      <p class="qs-bulk-count">
        <?php if ($n === 0): ?>
          <?= $this->icon('info') ?> <?= $this->e($this->t('preview.none', ['matched' => (string) $draft['matched']])) ?>
        <?php else: ?>
          <?= $this->icon('list-checks') ?> <strong><?= $this->e($this->t('preview.count', ['n' => (string) $n])) ?></strong>
          <?php if ($draft['matched'] > $n): ?>
            <span class="qs-muted"><?= $this->e($this->t('preview.unchanged', ['n' => (string) ($draft['matched'] - $n)])) ?></span>
          <?php endif ?>
        <?php endif ?>
      </p>

      <?php if ($n > 0): ?>
        <div class="qs-table-wrap qs-bulk-preview">
          <table class="qs-table">
            <thead>
              <tr>
                <th scope="col"><?= $this->e($draft['pk']) ?></th>
                <?php if ($draft['label'] !== null): ?><th scope="col"><?= $this->e($draft['label']) ?></th><?php endif ?>
                <?php foreach ($draft['columns'] as $col): ?><th scope="col"><?= $this->e($col) ?></th><?php endforeach ?>
              </tr>
            </thead>
            <tbody>
              <?php foreach (array_slice($draft['rows'], 0, $previewRows) as $r): ?>
                <tr>
                  <td><code><?= $this->e($r['pk']) ?></code></td>
                  <?php if ($draft['label'] !== null): ?><td><?= $this->e($value($r['label']) ?? '') ?></td><?php endif ?>
                  <?php foreach ($draft['columns'] as $col): ?>
                    <td>
                      <?php if (array_key_exists($col, $r['new'])): ?>
                        <span class="qs-bulk-old"><?= $r['old'][$col] === null ? '<em>NULL</em>' : $this->e($value($r['old'][$col])) ?></span>
                        <?= $this->icon('arrow-right', 'qs-bulk-arrow') ?>
                        <span class="qs-bulk-new"><?= $r['new'][$col] === null ? '<em>NULL</em>' : $this->e($value($r['new'][$col])) ?></span>
                      <?php else: ?>
                        <span class="qs-muted"><?= $this->e($this->t('preview.same')) ?></span>
                      <?php endif ?>
                    </td>
                  <?php endforeach ?>
                </tr>
              <?php endforeach ?>
            </tbody>
          </table>
        </div>
        <?php if ($n > $previewRows): ?>
          <p class="qs-muted qs-bulk-more"><?= $this->e($this->t('preview.more', ['shown' => (string) $previewRows, 'n' => (string) $n])) ?></p>
        <?php endif ?>
      <?php endif ?>

      <details class="qs-report-sql">
        <summary><?= $this->icon('database') ?> <?= $this->e($this->t('sql')) ?></summary>
        <pre><?= $this->e($draft['statement']) ?></pre>
        <p><?= $this->e($this->t('sql_help')) ?></p>
      </details>

      <div class="qs-builder-actions">
        <form method="post" action="<?= $this->e($module->url(['a' => 'discard'])) ?>">
          <?= $this->csrfField() ?>
          <button type="submit" class="qs-btn"><?= $this->icon('x') ?> <?= $this->e($this->t('discard')) ?></button>
        </form>
        <?php if ($n > 0): ?>
          <form method="post" action="<?= $this->e($module->url(['a' => 'apply'])) ?>" data-busy="<?= $this->e($this->t('apply_working')) ?>">
            <?= $this->csrfField() ?>
            <button type="submit" class="qs-btn qs-btn-primary" data-confirm-variant="danger"
                    data-confirm="<?= $this->e($this->t('confirm_apply', ['n' => (string) $n, 'table' => $draft['table']])) ?>">
              <?= $this->icon('check') ?> <?= $this->e($this->t('apply', ['n' => (string) $n])) ?>
            </button>
          </form>
        <?php endif ?>
      </div>
    </section>
  <?php endif ?>

  <?php if ($history): ?>
    <section class="qs-bulk-history">
      <h2><?= $this->icon('history') ?> <?= $this->e($this->t('history.title')) ?></h2>
      <div class="qs-table-wrap">
        <table class="qs-table">
          <thead>
            <tr>
              <th scope="col"><?= $this->e($this->t('history.date')) ?></th>
              <th scope="col"><?= $this->e($this->t('history.user')) ?></th>
              <th scope="col"><?= $this->e($this->t('history.table')) ?></th>
              <th scope="col"><?= $this->e($this->t('history.prompt')) ?></th>
              <th scope="col" class="qs-align-right"><?= $this->e($this->t('history.rows')) ?></th>
              <th scope="col"></th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($history as $h): ?>
              <tr>
                <td><?= $this->e(substr((string) $h['created_at'], 0, 16)) ?></td>
                <td><?= $this->e((string) ($h['user_name'] ?? '')) ?></td>
                <td><code><?= $this->e($h['table_name']) ?></code></td>
                <td title="<?= $this->e((string) $h['statement']) ?>"><?= $this->e($h['prompt']) ?></td>
                <td class="qs-align-right"><?= $this->e((string) $h['row_count']) ?></td>
                <td class="qs-align-right">
                  <?php if ($h['undone_at'] !== null): ?>
                    <span class="qs-muted"><?= $this->e($this->t('history.undone', ['date' => substr((string) $h['undone_at'], 0, 16), 'user' => (string) ($h['undone_name'] ?? '')])) ?></span>
                  <?php else: ?>
                    <form method="post" action="<?= $this->e($module->url(['a' => 'undo'])) ?>">
                      <?= $this->csrfField() ?>
                      <input type="hidden" name="id" value="<?= $this->e((string) $h['id']) ?>">
                      <button type="submit" class="qs-btn qs-btn-sm" data-confirm="<?= $this->e($this->t('confirm_undo', ['n' => (string) $h['row_count'], 'table' => $h['table_name']])) ?>">
                        <?= $this->icon('undo') ?> <?= $this->e($this->t('history.undo')) ?>
                      </button>
                    </form>
                  <?php endif ?>
                </td>
              </tr>
            <?php endforeach ?>
          </tbody>
        </table>
      </div>
    </section>
  <?php endif ?>
</div>
