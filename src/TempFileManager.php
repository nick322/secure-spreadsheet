<?php

namespace Nick\SecureSpreadsheet;

use RuntimeException;

class TempFileManager
{
    /**
     * Job directories that still have to be removed, keyed by path.
     *
     * @var array<string, true>
     */
    private static $pendingJobDirs = [];

    private static $shutdownRegistered = false;

    private $baseDir;

    private $jobDir;

    public function __construct(?string $preferredDir = null)
    {
        $this->baseDir = $this->resolveBaseDir($preferredDir);
        $this->jobDir = $this->createJobDir();

        self::$pendingJobDirs[$this->jobDir] = true;

        // Safety net only: callers are expected to call cleanup() as soon as
        // they are done. One shared handler is registered instead of one per
        // instance, so long-running processes do not keep every instance alive.
        if (! self::$shutdownRegistered) {
            register_shutdown_function([self::class, 'cleanupAll']);
            self::$shutdownRegistered = true;
        }
    }

    private function resolveBaseDir(?string $preferredDir): string
    {
        $candidates = array_filter([
            $preferredDir,
            getenv('TMPDIR'),
            getenv('TMP'),
            getenv('TEMP'),
            sys_get_temp_dir(),
            '/tmp',
            getcwd().DIRECTORY_SEPARATOR.'tmp',
        ]);

        foreach ($candidates as $dir) {
            if ($this->isUsableDir($dir)) {
                return rtrim($dir, DIRECTORY_SEPARATOR);
            }
        }

        throw new RuntimeException('No usable temp directory.');
    }

    private function isUsableDir(string $dir): bool
    {
        return is_dir($dir)
            && is_writable($dir)
            && ! is_link($dir);
    }

    private function createJobDir(): string
    {
        $jobDir = $this->baseDir.DIRECTORY_SEPARATOR.'job_'.bin2hex(random_bytes(8));

        if (! mkdir($jobDir, 0700)) {
            throw new RuntimeException('Failed to create job temp directory');
        }

        return $jobDir;
    }

    public function path(string $name): string
    {
        return $this->jobDir.DIRECTORY_SEPARATOR.$name;
    }

    public function cleanup(): void
    {
        self::removeJobDir($this->jobDir);
    }

    /**
     * Remove every job directory that was not cleaned up explicitly.
     */
    public static function cleanupAll(): void
    {
        foreach (array_keys(self::$pendingJobDirs) as $jobDir) {
            self::removeJobDir($jobDir);
        }
    }

    private static function removeJobDir(string $jobDir): void
    {
        unset(self::$pendingJobDirs[$jobDir]);

        if (! is_dir($jobDir)) {
            return;
        }

        $files = glob($jobDir.DIRECTORY_SEPARATOR.'*') ?: [];
        foreach ($files as $file) {
            @unlink($file);
        }

        @rmdir($jobDir);
    }
}
