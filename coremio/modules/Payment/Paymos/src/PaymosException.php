<?php

/**
 * Paymos Payments for WISECP v5 — Structured Sanitized API Exception.
 *
 * @package Paymos\Wisecp
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Paymos\Wisecp;

use RuntimeException;
use Throwable;

/**
 * Structured exception carrying an HTTP status and a sanitized RFC 9457 ProblemDetails
 * envelope (never exposes raw upstream secrets or stack traces).
 */
final class PaymosException extends RuntimeException
{
    private ProblemDetails $problem;

    public function __construct(ProblemDetails $problem, ?Throwable $previous = null)
    {
        $this->problem = $problem;
        parent::__construct($problem->toSafeSummary(), $problem->getStatus(), $previous);
    }

    public static function fromProblem(ProblemDetails $problem, ?Throwable $previous = null): self
    {
        return new self($problem, $previous);
    }

    public static function fromMessage(
        int $status,
        string $code,
        string $detail,
        ?Throwable $previous = null
    ): self {
        return new self(ProblemDetails::create($status, $code, $detail), $previous);
    }

    public function getHttpStatus(): int
    {
        return $this->problem->getStatus();
    }

    public function getErrorCode(): string
    {
        return $this->problem->getCode() ?? ProblemDetails::defaultCodeForStatus($this->problem->getStatus());
    }

    public function getProblemDetails(): ProblemDetails
    {
        return $this->problem;
    }
}
