<?php

namespace Nick\SecureSpreadsheet\Tests;

use Nick\SecureSpreadsheet\Encrypt;
use Nick\SecureSpreadsheet\Tests\Support\AgileDecryptor;
use PHPUnit\Framework\TestCase;
use RuntimeException;

require_once __DIR__.'/Support/CompoundFileReader.php';
require_once __DIR__.'/Support/AgileDecryptor.php';

/**
 * Encrypts, decrypts with the independent test decryptor (password check and
 * HMAC integrity check included) and compares with the original bytes.
 */
class RoundTripTest extends TestCase
{
    private $files = [];

    protected function tearDown(): void
    {
        foreach ($this->files as $file) {
            if (file_exists($file)) {
                unlink($file);
            }
        }
        $this->files = [];
    }

    public function test_spreadsheet_file_to_file()
    {
        $encrypted = $this->tempFile();

        (new Encrypt)->input('Book1.xlsx')->password('111')->output($encrypted);

        $this->assertSame(file_get_contents('Book1.xlsx'), AgileDecryptor::decrypt($encrypted, '111'));
    }

    public function test_spreadsheet_file_to_memory()
    {
        $encrypted = $this->tempFile(
            (new Encrypt(true))->inputFile('Book1.xlsx')->password('111')->output()
        );

        $this->assertSame(file_get_contents('Book1.xlsx'), AgileDecryptor::decrypt($encrypted, '111'));
    }

    public function test_spreadsheet_memory_to_memory()
    {
        $original = file_get_contents('Book1.xlsx');
        $encrypted = $this->tempFile(
            (new Encrypt(true))->input($original)->password('111')->output()
        );

        $this->assertSame($original, AgileDecryptor::decrypt($encrypted, '111'));
    }

    public function test_unicode_password()
    {
        $password = "p\u{00E4}ss \u{5BC6}\u{78BC} \u{1F525}";
        $encrypted = $this->tempFile();

        (new Encrypt)->input('Book1.xlsx')->password($password)->output($encrypted);

        $this->assertSame(file_get_contents('Book1.xlsx'), AgileDecryptor::decrypt($encrypted, $password));
    }

    /**
     * Sizes around the 16-byte AES block, the 4096-byte segment and the
     * 4096-byte limit under which OLE stores a stream in the mini stream.
     *
     * A loop instead of a data provider: PHPUnit 9 (PHP 7.3) only has the
     * annotation and PHPUnit 12+ only has the attribute.
     */
    private const SIZES = [0, 1, 15, 16, 17, 4080, 4087, 4088, 4095, 4096, 4097, 4096 * 3, 4096 * 3 + 1, 300 * 1024 + 7];

    public function test_sizes_file_to_file()
    {
        foreach (self::SIZES as $size) {
            $original = $size > 0 ? random_bytes($size) : '';
            $input = $this->tempFile($original);
            $encrypted = $this->tempFile();

            (new Encrypt)->input($input)->password('111')->output($encrypted);

            $this->assertTrue($original === AgileDecryptor::decrypt($encrypted, '111'), "Round trip failed for $size bytes");
        }
    }

    public function test_sizes_memory_to_memory()
    {
        foreach (self::SIZES as $size) {
            if ($size === 0) {
                continue; // covered by the file test
            }

            $original = random_bytes($size);
            $encrypted = $this->tempFile(
                (new Encrypt(true))->input($original)->password('111')->output()
            );

            $this->assertTrue($original === AgileDecryptor::decrypt($encrypted, '111'), "Round trip failed for $size bytes");
        }
    }

    public function test_wrong_password_is_rejected()
    {
        $encrypted = $this->tempFile();

        (new Encrypt)->input('Book1.xlsx')->password('111')->output($encrypted);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Wrong password');

        AgileDecryptor::decrypt($encrypted, '112');
    }

    public function test_modified_file_fails_the_integrity_check()
    {
        $encrypted = $this->tempFile();

        (new Encrypt)->input('Book1.xlsx')->password('111')->output($encrypted);

        // Flip one byte in the middle of the file: it lands in the encrypted package.
        $bytes = file_get_contents($encrypted);
        $middle = intdiv(strlen($bytes), 2);
        $bytes[$middle] = chr(ord($bytes[$middle]) ^ 0x01);
        file_put_contents($encrypted, $bytes);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Integrity check failed');

        AgileDecryptor::decrypt($encrypted, '111');
    }

    private function tempFile(?string $contents = null): string
    {
        $file = dirname(__DIR__).DIRECTORY_SEPARATOR.'tmp'.DIRECTORY_SEPARATOR.'roundtrip_'.bin2hex(random_bytes(6));
        $this->files[] = $file;

        if ($contents !== null) {
            file_put_contents($file, $contents);
        }

        return $file;
    }
}
