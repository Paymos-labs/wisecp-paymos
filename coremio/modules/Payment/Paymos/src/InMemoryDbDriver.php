<?php

declare(strict_types=1);

namespace Paymos\Wisecp\Internal;

/**
 * Deterministic relational storage driver for CLI/unit tests without external database extensions,
 * mirroring PdoDbDriver unique-key, CAS, ordering, locking, and savepoint-safe transaction semantics.
 */
final class InMemoryDbDriver implements DbDriverInterface
{
    public bool $schemaEnsured = false;

    /** @var array<string, array<string, array<string, mixed>>> */
    private array $tables = [
        PdoEventStore::TABLE => [],
        SnapshotStore::TABLE => [],
        CredentialStore::TABLE => [],
        RefundIntentStore::TABLE => [],
        RefundIntentStore::EXTERNAL_TABLE => [],
    ];

    /** @var array<string, bool> */
    private array $locks = [];

    /** @var list<array<string, array<string, array<string, mixed>>>> */
    private array $txStack = [];

    public function ensureSchema(): void
    {
        $this->schemaEnsured = true;
        foreach ([
            PdoEventStore::TABLE,
            SnapshotStore::TABLE,
            CredentialStore::TABLE,
            RefundIntentStore::TABLE,
            RefundIntentStore::EXTERNAL_TABLE,
        ] as $table) {
            if (!isset($this->tables[$table])) {
                $this->tables[$table] = [];
            }
        }
    }

    public function insertUnique(string $table, array $row, string $primaryKey): bool
    {
        $this->ensureSchema();
        $pk = (string) ($row[$primaryKey] ?? '');
        if ($pk === '') {
            throw new \InvalidArgumentException('Primary key cannot be empty.');
        }
        if (array_key_exists($pk, $this->tables[$table])) {
            return false;
        }
        if ($table === RefundIntentStore::TABLE) {
            foreach ($this->tables[$table] as $existing) {
                if (
                    ((string) $existing['installation_id'] === (string) $row['installation_id']
                        && (string) $existing['request_token'] === (string) $row['request_token'])
                    || (string) $existing['external_order_id'] === (string) $row['external_order_id']
                    || ($row['withdrawal_id'] !== null && $existing['withdrawal_id'] !== null
                        && (string) $existing['withdrawal_id'] === (string) $row['withdrawal_id'])
                ) {
                    return false;
                }
            }
        }
        $this->tables[$table][$pk] = $row;

        return true;
    }

    public function upsert(string $table, array $row, string $primaryKey): void
    {
        $this->ensureSchema();
        $pk = (string) ($row[$primaryKey] ?? '');
        if ($pk === '') {
            throw new \InvalidArgumentException('Primary key cannot be empty.');
        }
        $this->tables[$table][$pk] = $row;
    }

    public function selectOne(string $table, array $where, ?string $orderBy = null): ?array
    {
        $rows = $this->selectAll($table, $where, $orderBy, 1);

        return $rows[0] ?? null;
    }

    public function selectAll(
        string $table,
        array $where,
        ?string $orderBy = null,
        ?int $limit = null,
        array $gteWhere = [],
        array $lteWhere = [],
        array $gtWhere = [],
        array $notInWhere = [],
        ?array $keysetDesc = null
    ): array {
        $this->ensureSchema();
        $matches = [];
        foreach ($this->tables[$table] as $row) {
            if ($this->matchesPredicates($row, $where, [], $lteWhere, $gteWhere, $gtWhere, $notInWhere, $keysetDesc)) {
                $matches[] = $row;
            }
        }

        if ($orderBy !== null && trim($orderBy) !== '') {
            $clauses = array_values(array_filter(array_map('trim', explode(',', $orderBy))));
            usort($matches, static function (array $a, array $b) use ($clauses): int {
                foreach ($clauses as $clause) {
                    $parts = preg_split('/\s+/', $clause);
                    $col = is_array($parts) ? ($parts[0] ?? '') : '';
                    $dir = is_array($parts) ? strtoupper($parts[1] ?? 'ASC') : 'ASC';
                    $va = $a[$col] ?? null;
                    $vb = $b[$col] ?? null;
                    if ($va == $vb) {
                        continue;
                    }
                    $cmp = ($va < $vb) ? -1 : 1;
                    return $dir === 'DESC' ? -$cmp : $cmp;
                }
                return 0;
            });
        }

        if ($limit !== null) {
            return array_slice($matches, 0, max(0, $limit));
        }

        return $matches;
    }

    public function updateWhere(string $table, array $values, array $where, array $lteWhere = []): int
    {
        $this->ensureSchema();
        $affected = 0;
        foreach ($this->tables[$table] as $pk => $row) {
            if (!$this->matchesPredicates($row, $where, [], $lteWhere, [], [])) {
                continue;
            }
            foreach ($values as $col => $val) {
                $row[$col] = $val;
            }
            $this->tables[$table][$pk] = $row;
            $affected++;
        }

        return $affected;
    }

    public function deleteWhere(
        string $table,
        array $where,
        array $ltWhere = [],
        ?int $limit = null,
        array $lteWhere = []
    ): int {
        $this->ensureSchema();
        $deleted = 0;
        foreach ($this->tables[$table] as $pk => $row) {
            if ($limit !== null && $deleted >= $limit) {
                break;
            }
            if (!$this->matchesPredicates($row, $where, $ltWhere, $lteWhere, [], [])) {
                continue;
            }
            unset($this->tables[$table][$pk]);
            $deleted++;
        }

        return $deleted;
    }

    public function acquireNamedLock(string $name, int $timeoutSeconds = 10): bool
    {
        if (isset($this->locks[$name])) {
            return false;
        }
        $this->locks[$name] = true;

        return true;
    }

    public function ownsNamedLock(string $name): bool
    {
        return isset($this->locks[$name]);
    }

    public function releaseNamedLock(string $name): void
    {
        unset($this->locks[$name]);
    }

    public function inTransaction(): bool
    {
        return $this->txStack !== [];
    }

    public function beginTransaction(): void
    {
        $this->txStack[] = $this->tables;
    }

    public function commit(): bool
    {
        if ($this->txStack !== []) {
            array_pop($this->txStack);
        }

        return true;
    }

    public function rollBack(): void
    {
        if ($this->txStack !== []) {
            $this->tables = array_pop($this->txStack);
        }
    }

    public function countRows(string $table): int
    {
        return count($this->tables[$table] ?? []);
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    public function dumpTable(string $table): array
    {
        return $this->tables[$table] ?? [];
    }

    /**
     * @param array<string, mixed>                                                                 $row
     * @param array<string, scalar|null>                                                           $where
     * @param array<string, scalar>                                                                $ltWhere
     * @param array<string, scalar>                                                                $lteWhere
     * @param array<string, scalar>                                                                $gteWhere
     * @param array<string, scalar>                                                                $gtWhere
     * @param array<string, list<scalar>>                                                          $notInWhere
     * @param array{columns: array{0: string, 1: string}, values: array{0: scalar, 1: scalar}}|null $keysetDesc
     */
    private function matchesPredicates(
        array $row,
        array $where,
        array $ltWhere,
        array $lteWhere,
        array $gteWhere,
        array $gtWhere,
        array $notInWhere = [],
        ?array $keysetDesc = null
    ): bool {
        foreach ($where as $col => $val) {
            $actual = $row[$col] ?? null;
            if ($val === null) {
                if ($actual !== null) {
                    return false;
                }
            } elseif ((string) $actual !== (string) $val) {
                return false;
            }
        }
        foreach ($ltWhere as $col => $val) {
            if (!isset($row[$col]) || !($row[$col] < $val)) {
                return false;
            }
        }
        foreach ($lteWhere as $col => $val) {
            if (!isset($row[$col]) || !($row[$col] <= $val)) {
                return false;
            }
        }
        foreach ($gteWhere as $col => $val) {
            if (!isset($row[$col]) || !($row[$col] >= $val)) {
                return false;
            }
        }
        foreach ($gtWhere as $col => $val) {
            if (!isset($row[$col]) || !($row[$col] > $val)) {
                return false;
            }
        }
        foreach ($notInWhere as $col => $excluded) {
            $actual = $row[$col] ?? null;
            foreach ($excluded as $ex) {
                if ($actual !== null && (string) $actual === (string) $ex) {
                    return false;
                }
            }
        }
        if ($keysetDesc !== null) {
            $c1 = $keysetDesc['columns'][0];
            $c2 = $keysetDesc['columns'][1];
            $v1 = $keysetDesc['values'][0];
            $v2 = $keysetDesc['values'][1];
            $a1 = $row[$c1] ?? null;
            $a2 = $row[$c2] ?? null;
            if ($a1 == $v1) {
                if (!(strcmp((string) $a2, (string) $v2) < 0)) {
                    return false;
                }
            } elseif (!($a1 < $v1)) {
                return false;
            }
        }

        return true;
    }
}
