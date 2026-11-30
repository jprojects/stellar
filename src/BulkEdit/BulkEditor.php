<?php
declare(strict_types=1);

namespace Quasar\BulkEdit;

use PDO;
use Quasar\Core\Database;
use Quasar\Core\ModuleRegistry;
use Quasar\Reports\ReportRunner;
use Quasar\Reports\ReportSchema;
use Quasar\Reports\SqlGuard;

/**
 * Edición en bloque de cualquier tabla de la BD (Administración → Edición en bloque).
 *
 * La IA solo propone una condición (WHERE) y una expresión por columna; aquí:
 *  1. Se validan con SqlGuard (fragmentos de una SELECT: sin escritura, sin otras BD, solo tablas permitidas).
 *  2. Vista previa: una SELECT en una transacción de solo lectura calcula, fila a fila, el valor actual y el nuevo.
 *  3. Al confirmar, Quasar actualiza esas filas por su clave primaria con los valores ya calculados (parámetros,
 *     nunca SQL de la IA) y solo si no han cambiado desde la vista previa. Lo cambiado queda en bulk_edits para
 *     poder deshacerlo.
 */
final class BulkEditor
{
    /** Tablas que nunca se editan (secretos, permisos, registros del propio sistema). */
    public const EXCLUDED = ['api_tokens', 'settings', 'bulk_edits', 'ai_usage', 'user_permissions', 'group_permissions'];
    /** Tipos de columna que no se pueden editar como texto. */
    private const BINARY_TYPES = ['blob', 'tinyblob', 'mediumblob', 'longblob', 'binary', 'varbinary', 'bit', 'geometry', 'point', 'linestring', 'polygon', 'multipoint', 'multilinestring', 'multipolygon', 'geometrycollection'];
    private const LABEL_COLUMNS = ['name', 'title', 'label', 'nombre', 'nom', 'titulo', 'titol', 'description', 'email', 'code', 'username'];

    /** @var array<string,array{pk:?string,columns:list<array{name:string,type:string,data:string,key:string,extra:string,nullable:bool,comment:string}>,base:bool}>|null */
    private ?array $info = null;

    /** @param array<string,mixed> $config config['bulk_edit'] */
    public function __construct(
        private readonly Database $db,
        private readonly array $config,
        private readonly ?ModuleRegistry $modules = null,
    ) {
    }

    // ---------------------------------------------------------------- tablas

    /**
     * Tablas y vistas que se pueden leer (condiciones y subconsultas): todas las de la BD menos las excluidas,
     * o solo las de 'bulk_edit.tables' si se indican.
     * @return list<string>
     */
    public function readableTables(): array
    {
        $never = array_map('strtolower', [...SqlGuard::NEVER, ...self::EXCLUDED, ...array_map('strval', (array) ($this->config['exclude'] ?? []))]);
        $only = array_map('strval', (array) ($this->config['tables'] ?? []));
        $out = [];
        foreach (array_keys($this->info()) as $t) {
            if (!in_array(strtolower($t), $never, true) && ($only === [] || in_array($t, $only, true))) {
                $out[] = $t;
            }
        }
        return $out;
    }

    /**
     * Tablas que se pueden modificar: tablas (no vistas) legibles con clave primaria de una sola columna.
     * @return array<string,string> tabla => nombre que se muestra (título del módulo que la usa, si lo hay)
     */
    public function editableTables(): array
    {
        $titles = [];
        foreach ($this->modules?->all() ?? [] as $m) {
            if (!$m->isPage()) {
                $titles[$m->table()] ??= $m->title();
            }
        }
        $out = [];
        foreach ($this->readableTables() as $t) {
            $i = $this->info()[$t];
            if ($i['base'] && $i['pk'] !== null && $this->editableColumns($t) !== []) {
                $out[$t] = isset($titles[$t]) ? $titles[$t] . " ($t)" : $t;
            }
        }
        asort($out, SORT_NATURAL | SORT_FLAG_CASE);
        return $out;
    }

    public function isEditable(string $table): bool
    {
        return isset($this->editableTables()[$table]);
    }

    public function primaryKey(string $table): string
    {
        return (string) $this->info()[$table]['pk'];
    }

    /**
     * Columnas que se pueden cambiar: ni la clave primaria, ni autoincrementales, ni generadas, ni binarias.
     * @return array<string,string> columna => tipo
     */
    public function editableColumns(string $table): array
    {
        $out = [];
        foreach ($this->info()[$table]['columns'] ?? [] as $c) {
            if ($c['key'] === 'PRI' || str_contains($c['extra'], 'auto_increment') || str_contains($c['extra'], 'GENERATED')
                || in_array($c['data'], self::BINARY_TYPES, true)) {
                continue;
            }
            $out[$c['name']] = $c['type'];
        }
        return $out;
    }

    /** Columna que ayuda a reconocer cada fila en la vista previa (name, title…; si no, el primer texto). */
    public function labelColumn(string $table): ?string
    {
        $cols = $this->info()[$table]['columns'] ?? [];
        foreach (self::LABEL_COLUMNS as $wanted) {
            foreach ($cols as $c) {
                if ($c['name'] === $wanted) {
                    return $wanted;
                }
            }
        }
        foreach ($cols as $c) {
            if (in_array($c['data'], ['varchar', 'char'], true) && $c['key'] !== 'PRI') {
                return $c['name'];
            }
        }
        return null;
    }

    /** Esquema para la IA: las tablas legibles con columnas, significado (módulos) y relaciones. */
    public function schema(): ReportSchema
    {
        return new ReportSchema($this->db, ['tables' => $this->readableTables()], $this->modules);
    }

    public function guard(): SqlGuard
    {
        return $this->schema()->guard();
    }

    // ---------------------------------------------------------------- vista previa

    /**
     * Valida la propuesta de la IA y calcula qué filas cambian y cómo (sin escribir nada).
     * @param list<array{column:string,expression:string}> $changes
     * @return array{error:?string,sql:string,statement:string,rows:list<array{pk:string,label:?string,old:array<string,?string>,new:array<string,?string>}>,matched:int}
     */
    public function preview(string $table, string $where, array $changes): array
    {
        $statement = $this->statement($table, $where, $changes);
        $fail = static fn (string $error) => ['error' => $error, 'sql' => '', 'statement' => $statement, 'rows' => [], 'matched' => 0];
        if (!$this->isEditable($table)) {
            return $fail("la tabla $table no se puede editar");
        }
        $where = trim($where);
        if ($where === '') {
            return $fail('falta la condición (WHERE); para todas las filas, 1 = 1');
        }
        $editable = $this->editableColumns($table);
        $set = [];
        foreach ($changes as $c) {
            $col = (string) ($c['column'] ?? '');
            $expr = trim((string) ($c['expression'] ?? ''));
            if (!isset($editable[$col])) {
                return $fail("la columna $col no existe o no se puede modificar");
            }
            if ($expr === '' || isset($set[$col])) {
                return $fail("expresión vacía o repetida para la columna $col");
            }
            $set[$col] = $expr;
        }
        if ($set === []) {
            return $fail('no hay ninguna columna que cambiar');
        }

        $t = Database::ident($table);
        $guard = $this->guard();
        if (($e = $guard->check("SELECT 1 FROM $t WHERE ($where)")) !== null) {
            return $fail("condición: $e");
        }
        foreach ($set as $col => $expr) {
            if (($e = $guard->check("SELECT ($expr) FROM $t")) !== null) {
                return $fail("expresión de $col: $e");
            }
        }

        $pk = $this->primaryKey($table);
        $label = $this->labelColumn($table);
        $select = ["CAST($t." . Database::ident($pk) . ' AS CHAR) AS qs_pk'];
        $select[] = $label !== null ? "CAST($t." . Database::ident($label) . ' AS CHAR) AS qs_label' : 'NULL AS qs_label';
        $cols = array_keys($set);
        foreach ($cols as $i => $col) {
            $select[] = "CAST($t." . Database::ident($col) . " AS CHAR) AS qs_o$i";
            $select[] = "CAST(({$set[$col]}) AS CHAR) AS qs_n$i";
        }
        $sql = 'SELECT ' . implode(', ', $select) . " FROM $t WHERE ($where) ORDER BY $t." . Database::ident($pk);

        $max = $this->maxRows();
        try {
            $result = $this->runner()->select($sql, [], $max);
        } catch (\PDOException $e) {
            return $fail($e->getMessage());
        }
        if ($result['truncated']) {
            return ['error' => null, 'sql' => $sql, 'statement' => $statement, 'rows' => [], 'matched' => $max + 1];
        }
        $rows = [];
        foreach ($result['rows'] as $r) {
            $old = $new = [];
            foreach ($cols as $i => $col) {
                // Solo lo que de verdad cambia (comparación exacta del texto: también mayúsculas)
                if ($r["qs_o$i"] !== $r["qs_n$i"]) {
                    $old[$col] = $r["qs_o$i"];
                    $new[$col] = $r["qs_n$i"];
                }
            }
            if ($new) {
                $rows[] = ['pk' => (string) $r['qs_pk'], 'label' => $r['qs_label'], 'old' => $old, 'new' => $new];
            }
        }
        return ['error' => null, 'sql' => $sql, 'statement' => $statement, 'rows' => $rows, 'matched' => count($result['rows'])];
    }

    /** UPDATE equivalente (solo para leerlo: nunca se ejecuta así). */
    public function statement(string $table, string $where, array $changes): string
    {
        $sets = [];
        foreach ($changes as $c) {
            $sets[] = '  `' . (string) ($c['column'] ?? '') . '` = ' . trim((string) ($c['expression'] ?? ''));
        }
        return "UPDATE `$table` SET\n" . implode(",\n", $sets) . "\nWHERE " . trim($where);
    }

    public function maxRows(): int
    {
        return max(1, (int) ($this->config['max_rows'] ?? 1000));
    }

    // ---------------------------------------------------------------- aplicar y deshacer

    /**
     * Escribe los valores nuevos fila a fila, solo en las filas que siguen como en la vista previa.
     * @param list<array{pk:string,label:?string,old:array<string,?string>,new:array<string,?string>}> $rows
     * @return array{applied:list<array{pk:string,label:?string,old:array<string,?string>,new:array<string,?string>}>,skipped:int}
     */
    public function apply(string $table, array $rows): array
    {
        return $this->write($table, $rows, 'old', 'new');
    }

    /**
     * Vuelve a poner los valores anteriores en las filas que siguen con el valor que dejó la edición.
     * @return array{applied:list<array>,skipped:int}
     */
    public function undo(string $table, array $rows): array
    {
        return $this->write($table, $rows, 'new', 'old');
    }

    /**
     * @param 'old'|'new' $expected valores que debe tener la fila ahora
     * @param 'old'|'new' $target valores que se escriben
     */
    private function write(string $table, array $rows, string $expected, string $target): array
    {
        if (!$this->isEditable($table)) {
            throw new \RuntimeException("La tabla $table no se puede editar");
        }
        $editable = $this->editableColumns($table);
        $t = Database::ident($table);
        $pk = Database::ident($this->primaryKey($table));
        $pdo = $this->db->pdo();
        $applied = [];
        $skipped = 0;
        $pdo->beginTransaction();
        try {
            foreach ($rows as $row) {
                $cols = array_keys($row[$target]);
                foreach ($cols as $col) {
                    if (!isset($editable[$col])) {
                        throw new \RuntimeException("La columna $col no se puede modificar");
                    }
                }
                // ¿Sigue igual que en la vista previa? (texto exacto, en binario para distinguir mayúsculas)
                $checks = $params = [];
                foreach ($cols as $col) {
                    $checks[] = 'CAST(CAST(' . Database::ident($col) . ' AS CHAR) AS BINARY) <=> CAST(? AS BINARY)';
                    $params[] = $row[$expected][$col];
                }
                $found = $this->db->fetchValue(
                    "SELECT 1 FROM $t WHERE $pk = ? AND " . implode(' AND ', $checks) . ' FOR UPDATE',
                    [$row['pk'], ...$params]
                );
                if ($found === null) {
                    $skipped++;
                    continue;
                }
                $sets = array_map(static fn ($c) => Database::ident($c) . ' = ?', $cols);
                $this->db->query("UPDATE $t SET " . implode(', ', $sets) . " WHERE $pk = ?", [...array_values($row[$target]), $row['pk']]);
                // Lo que ha quedado guardado de verdad (la BD normaliza decimales, JSON…): es lo que se comprueba al deshacer
                $stored = $this->db->fetch(
                    'SELECT ' . implode(', ', array_map(static fn ($i, $c) => 'CAST(' . Database::ident($c) . " AS CHAR) AS c$i", array_keys($cols), $cols)) . " FROM $t WHERE $pk = ?",
                    [$row['pk']]
                ) ?? [];
                $now = [];
                foreach ($cols as $i => $col) {
                    $now[$col] = $stored["c$i"] ?? null;
                }
                $applied[] = ['pk' => $row['pk'], 'label' => $row['label'] ?? null, $expected => $row[$expected], $target => $now];
            }
            $pdo->commit();
        } catch (\Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        return ['applied' => $applied, 'skipped' => $skipped];
    }

    // ---------------------------------------------------------------- piezas

    private function runner(): ReportRunner
    {
        return new ReportRunner($this->db, max(1, (int) ($this->config['timeout'] ?? 15)), $this->maxRows() + 1);
    }

    /** Tablas de la BD con su clave primaria y sus columnas (una sola lectura de information_schema). */
    private function info(): array
    {
        if ($this->info !== null) {
            return $this->info;
        }
        $this->info = [];
        foreach ($this->db->fetchAll("SELECT TABLE_NAME t, TABLE_TYPE type FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()") as $r) {
            $this->info[(string) $r['t']] = ['pk' => null, 'columns' => [], 'base' => $r['type'] === 'BASE TABLE'];
        }
        $pkCount = [];
        $rows = $this->db->query(
            'SELECT TABLE_NAME t, COLUMN_NAME name, COLUMN_TYPE type, DATA_TYPE data, COLUMN_KEY k, EXTRA extra, IS_NULLABLE nullable, COLUMN_COMMENT comment
             FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME, ORDINAL_POSITION'
        )->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $r) {
            $t = (string) $r['t'];
            if (!isset($this->info[$t])) {
                continue;
            }
            $this->info[$t]['columns'][] = [
                'name' => (string) $r['name'], 'type' => (string) $r['type'], 'data' => strtolower((string) $r['data']),
                'key' => (string) $r['k'], 'extra' => (string) $r['extra'], 'nullable' => $r['nullable'] === 'YES',
                'comment' => (string) $r['comment'],
            ];
            if ($r['k'] === 'PRI') {
                $pkCount[$t] = ($pkCount[$t] ?? 0) + 1;
                $this->info[$t]['pk'] = (string) $r['name'];
            }
        }
        // Claves primarias de varias columnas: no se editan (no hay un id por fila)
        foreach ($pkCount as $t => $n) {
            if ($n > 1) {
                $this->info[$t]['pk'] = null;
            }
        }
        // Una columna con nombre no válido para Database::ident() deja la tabla fuera
        foreach ($this->info as $t => $i) {
            if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/', $t)) {
                unset($this->info[$t]);
                continue;
            }
            foreach ($i['columns'] as $c) {
                if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/', $c['name'])) {
                    $this->info[$t]['pk'] = null;
                }
            }
        }
        return $this->info;
    }
}
