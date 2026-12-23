<?php

namespace Illuminate\Tests\Auth;

use Nick\SecureSpreadsheet\Encrypt;
use PHPUnit\Framework\TestCase;

class EncryptorTest extends TestCase
{
    protected function setUp(): void
    {
        if (file_exists('bb.xlsx')) {
            unlink('bb.xlsx');
        }
    }

    public function test_encryptor()
    {
        (new Encrypt)->input('Book1.xlsx')->password('111')->output('bb.xlsx');
        $this->assertFileExists('bb.xlsx');
    }

    public function test_encryptor_with_binary_data()
    {
        $data = 'Book1.xlsx';
        $fp = fopen($data, 'rb');
        $binaryData = fread($fp, filesize($data));
        fclose($fp);
        $str = (new Encrypt($nofile = true))->input($binaryData)->password('111')->output();
        $this->assertEquals(12288, strlen($str));
    }

    public function test_file_input_with_memory_output()
    {
        $fromPath = (new Encrypt(true))->inputFile('Book1.xlsx')->password('111')->output();

        // Same size as encrypting the contents: the file was read, not the path string.
        $this->assertEquals(12288, strlen($fromPath));
    }

    public function test_input_file_with_file_output()
    {
        (new Encrypt)->inputFile('Book1.xlsx')->password('111')->output('bb.xlsx');
        $this->assertFileExists('bb.xlsx');
    }

    public function test_temp_files_are_removed_after_file_output()
    {
        $tmp = $this->tempFolder();

        (new Encrypt)->input('Book1.xlsx')->setTempPathFolder($tmp)->password('111')->output('bb.xlsx');

        $this->assertSame([], $this->jobDirs($tmp));
    }

    public function test_temp_files_are_removed_after_memory_output()
    {
        $tmp = $this->tempFolder();

        (new Encrypt(true))->input(file_get_contents('Book1.xlsx'))->setTempPathFolder($tmp)->password('111')->output();

        $this->assertSame([], $this->jobDirs($tmp));
    }

    public function test_temp_files_are_removed_when_output_fails()
    {
        $tmp = $this->tempFolder();
        $thrown = false;

        try {
            // No password set: fails after the package has been encrypted.
            (new Encrypt)->input('Book1.xlsx')->setTempPathFolder($tmp)->output('bb.xlsx');
        } catch (\Throwable $e) {
            $thrown = true;
        }

        $this->assertTrue($thrown);
        $this->assertSame([], $this->jobDirs($tmp));
    }

    private function tempFolder(): string
    {
        return dirname(__DIR__).DIRECTORY_SEPARATOR.'tmp';
    }

    private function jobDirs(string $tmp): array
    {
        return glob($tmp.DIRECTORY_SEPARATOR.'job_*') ?: [];
    }

    public function test_encryptor_with_set_temp_path_folder()
    {
        (new Encrypt)->input('Book1.xlsx')->setTempPathFolder(dirname(__DIR__).DIRECTORY_SEPARATOR.'tmp')->password('111')->output('bb.xlsx');
        $this->assertFileExists('bb.xlsx');
    }
}
