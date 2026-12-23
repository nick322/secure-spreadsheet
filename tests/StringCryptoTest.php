<?php

namespace Nick\SecureSpreadsheet\Tests;

use Nick\SecureSpreadsheet\CryptoHelper;
use Nick\SecureSpreadsheet\PackageEncryptor;
use PHPUnit\Framework\TestCase;

/**
 * The string helpers must give the same bytes as the array helpers they
 * replace in the encryption loop, and callers that still pass byte arrays to
 * PackageEncryptor must get the same package.
 */
class StringCryptoTest extends TestCase
{
    public function test_encrypt_bytes_matches_crypt()
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);
        $input = random_bytes(4096);

        $fromArrays = CryptoHelper::crypt(
            true,
            'AES',
            'ChainingModeCBC',
            array_values(unpack('C*', $key)),
            array_values(unpack('C*', $iv)),
            array_values(unpack('C*', $input))
        );

        $this->assertSame(
            pack('C*', ...$fromArrays),
            CryptoHelper::encryptBytes('AES', 'ChainingModeCBC', $key, $iv, $input)
        );
    }

    public function test_create_iv_bytes_matches_create_iv()
    {
        $salt = random_bytes(16);

        foreach ([0, 1, 255, 256, 70000] as $segment) {
            $fromArrays = CryptoHelper::createIV('SHA512', array_values(unpack('C*', $salt)), 16, $segment);

            $this->assertSame(
                pack('C*', ...$fromArrays),
                CryptoHelper::createIVBytes('SHA512', $salt, 16, $segment),
                "IV differs for segment $segment"
            );
        }
    }

    public function test_package_encryptor_accepts_array_and_string_chunks()
    {
        $data = random_bytes(4096 * 2 + 100);
        $salt = unpack('C*', random_bytes(16));
        $key = unpack('C*', random_bytes(32));
        $tmp = dirname(__DIR__).DIRECTORY_SEPARATOR.'tmp';

        $strings = function () use ($data) {
            foreach (str_split($data, 4096) as $chunk) {
                yield $chunk;
            }
        };
        $arrays = function () use ($data) {
            foreach (str_split($data, 4096) as $chunk) {
                yield unpack('C*', $chunk);
            }
        };

        $packages = [];
        foreach ([$strings, $arrays] as $input) {
            $result = PackageEncryptor::encrypt('AES', 'ChainingModeCBC', 'SHA512', 16, $salt, $key, $input, $tmp);
            $packages[] = file_get_contents($result['tmpFile']);
            $result['tempFileManager']->cleanup();
        }

        $this->assertSame($packages[0], $packages[1]);
        // 8-byte length header, then the data padded to the 16-byte AES block.
        $this->assertSame(8 + 4096 * 2 + 112, strlen($packages[0]));
        $this->assertSame(strlen($data), unpack('V', $packages[0])[1]);
    }
}
