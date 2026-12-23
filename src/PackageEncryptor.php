<?php

namespace Nick\SecureSpreadsheet;

use RuntimeException;

class PackageEncryptor
{
    public static function encrypt(
        string $cipherAlgorithm,
        string $cipherChaining,
        string $hashAlgorithm,
        int $blockSize,
        array $saltValue,
        array $key,
        callable $input,
        ?string $tmpPathFolder = null
    ) {

        $tmp = new TempFileManager($tmpPathFolder);

        $tmpFile = $tmp->path('file');

        try {
            if (is_callable($input) && is_a($in = $input(), 'Generator')) {
                $inputCount = 0;

                // The encrypted package is "<8-byte plaintext length><ciphertext>".
                // The length is only known at the end, so reserve its bytes,
                // stream the ciphertext after them and fill the length in last.
                // Nothing is read back into memory.
                $out = fopen($tmpFile, 'wb');
                if (! $out) {
                    throw new RuntimeException('Failed to open temp file for writing');
                }

                try {
                    self::write($out, str_repeat("\0", EncryptionConfig::PACKAGE_OFFSET));

                    foreach ($in as $i => $inputChunk) {
                        $inputCount += count($inputChunk);
                        $remainder = count($inputChunk) % $blockSize;
                        if ($remainder != 0) {
                            $inputChunk = array_pad($inputChunk, count($inputChunk) + (16 - $remainder), 0);
                        }

                        $iv = CryptoHelper::createIV($hashAlgorithm, $saltValue, $blockSize, $i);
                        $outputChunk = CryptoHelper::crypt(true, $cipherAlgorithm, $cipherChaining, $key, $iv, $inputChunk);

                        self::write($out, pack('C*', ...$outputChunk));
                        unset($inputChunk, $outputChunk, $iv);
                    }

                    rewind($out);
                    self::write($out, pack('C*', ...CryptoHelper::createUInt32LEBuffer($inputCount, EncryptionConfig::PACKAGE_OFFSET)));
                } finally {
                    fclose($out);
                }

                // The caller owns the temp files and must call cleanup() on the
                // manager once it has finished reading tmpFile.
                return ['tmpFile' => $tmpFile, 'tempFileManager' => $tmp];
            }
        } catch (\Throwable $e) {
            $tmp->cleanup();

            throw $e;
        }

        $tmp->cleanup();

        return [];
    }

    /**
     * @param  resource  $handle
     */
    private static function write($handle, string $bytes): void
    {
        if ($bytes !== '' && fwrite($handle, $bytes) !== strlen($bytes)) {
            throw new RuntimeException('Failed to write temp file (disk full?)');
        }
    }
}
