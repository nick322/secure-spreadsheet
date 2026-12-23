<?php

namespace Nick\SecureSpreadsheet\Tests\Support;

use RuntimeException;
use SimpleXMLElement;

/**
 * Test-only decryptor for files written by this package.
 *
 * It is written from the MS-OFFCRYPTO "agile encryption" description and does
 * not call any code in src/, so a test that decrypts back to the original bytes
 * checks the encryptor instead of repeating it.
 */
class AgileDecryptor
{
    private const BLOCK_KEY_VERIFIER_INPUT = "\xFE\xA7\xD2\x76\x3B\x4B\x9E\x79";

    private const BLOCK_KEY_VERIFIER_VALUE = "\xD7\xAA\x0F\x6D\x30\x61\x34\x4E";

    private const BLOCK_KEY_PACKAGE_KEY = "\x14\x6E\x0B\xE7\xAB\xAC\xD0\xD6";

    private const BLOCK_KEY_HMAC_KEY = "\x5F\xB2\xAD\x01\x0C\xB9\xE1\xF6";

    private const BLOCK_KEY_HMAC_VALUE = "\xA0\x67\x7F\x02\xB2\x2C\x84\x33";

    private const SEGMENT_SIZE = 4096;

    /**
     * Decrypt an encrypted file and return the original bytes.
     *
     * Throws when the password is wrong or the integrity check (HMAC) fails.
     */
    public static function decrypt(string $encryptedFile, string $password): string
    {
        $streams = CompoundFileReader::streams($encryptedFile);

        foreach (['EncryptionInfo', 'EncryptedPackage'] as $name) {
            if (! isset($streams[$name])) {
                throw new RuntimeException("Stream $name not found");
            }
        }

        $info = self::parseEncryptionInfo($streams['EncryptionInfo']);
        $package = $streams['EncryptedPackage'];

        // 1. Password verifier.
        $verifierInput = self::aesDecrypt(
            $info['encryptedVerifierHashInput'],
            self::passwordKey($password, $info, self::BLOCK_KEY_VERIFIER_INPUT),
            $info['passwordSalt']
        );
        $verifierHash = self::aesDecrypt(
            $info['encryptedVerifierHashValue'],
            self::passwordKey($password, $info, self::BLOCK_KEY_VERIFIER_VALUE),
            $info['passwordSalt']
        );
        if (! hash_equals(hash($info['passwordHash'], $verifierInput, true), substr($verifierHash, 0, $info['passwordHashSize']))) {
            throw new RuntimeException('Wrong password');
        }

        // 2. Package key.
        $packageKey = self::aesDecrypt(
            $info['encryptedKeyValue'],
            self::passwordKey($password, $info, self::BLOCK_KEY_PACKAGE_KEY),
            $info['passwordSalt']
        );
        $packageKey = substr($packageKey, 0, $info['keyBits'] / 8);

        // 3. Integrity: HMAC over the whole EncryptedPackage stream.
        $hmacKey = substr(self::aesDecrypt(
            $info['encryptedHmacKey'],
            $packageKey,
            self::iv($info, self::BLOCK_KEY_HMAC_KEY)
        ), 0, $info['hashSize']);
        $hmacValue = substr(self::aesDecrypt(
            $info['encryptedHmacValue'],
            $packageKey,
            self::iv($info, self::BLOCK_KEY_HMAC_VALUE)
        ), 0, $info['hashSize']);
        if (! hash_equals(hash_hmac($info['hash'], $package, $hmacKey, true), $hmacValue)) {
            throw new RuntimeException('Integrity check failed');
        }

        // 4. Package: 8-byte length, then 4096-byte segments with their own IV.
        $size = unpack('V', substr($package, 0, 4))[1];
        $cipherText = substr($package, 8);
        $plain = '';
        for ($segment = 0; $segment * self::SEGMENT_SIZE < strlen($cipherText); $segment++) {
            $plain .= self::aesDecrypt(
                substr($cipherText, $segment * self::SEGMENT_SIZE, self::SEGMENT_SIZE),
                $packageKey,
                self::iv($info, pack('V', $segment))
            );
        }

        if (strlen($plain) < $size) {
            throw new RuntimeException('Encrypted package is shorter than its declared length');
        }

        return substr($plain, 0, $size);
    }

    private static function parseEncryptionInfo(string $stream): array
    {
        if (substr($stream, 0, 8) !== "\x04\x00\x04\x00\x40\x00\x00\x00") {
            throw new RuntimeException('Not an agile EncryptionInfo stream');
        }

        $xml = new SimpleXMLElement(substr($stream, 8));
        $keyData = $xml->keyData->attributes();
        $integrity = $xml->dataIntegrity->attributes();
        $encryptedKey = $xml->keyEncryptors->keyEncryptor
            ->children('http://schemas.microsoft.com/office/2006/keyEncryptor/password')
            ->encryptedKey->attributes();

        foreach ([$keyData, $encryptedKey] as $attributes) {
            if ((string) $attributes['cipherAlgorithm'] !== 'AES' || (string) $attributes['cipherChaining'] !== 'ChainingModeCBC') {
                throw new RuntimeException('Only AES-CBC is supported by this test decryptor');
            }
        }

        return [
            'salt' => base64_decode((string) $keyData['saltValue']),
            'hash' => strtolower((string) $keyData['hashAlgorithm']),
            'hashSize' => (int) $keyData['hashSize'],
            'blockSize' => (int) $keyData['blockSize'],
            'keyBits' => (int) $keyData['keyBits'],
            'encryptedHmacKey' => base64_decode((string) $integrity['encryptedHmacKey']),
            'encryptedHmacValue' => base64_decode((string) $integrity['encryptedHmacValue']),
            'passwordSalt' => base64_decode((string) $encryptedKey['saltValue']),
            'passwordHash' => strtolower((string) $encryptedKey['hashAlgorithm']),
            'passwordHashSize' => (int) $encryptedKey['hashSize'],
            'passwordKeyBits' => (int) $encryptedKey['keyBits'],
            'spinCount' => (int) $encryptedKey['spinCount'],
            'encryptedVerifierHashInput' => base64_decode((string) $encryptedKey['encryptedVerifierHashInput']),
            'encryptedVerifierHashValue' => base64_decode((string) $encryptedKey['encryptedVerifierHashValue']),
            'encryptedKeyValue' => base64_decode((string) $encryptedKey['encryptedKeyValue']),
        ];
    }

    private static function passwordKey(string $password, array $info, string $blockKey): string
    {
        $hash = hash($info['passwordHash'], $info['passwordSalt'].iconv('UTF-8', 'UTF-16LE', $password), true);
        for ($i = 0; $i < $info['spinCount']; $i++) {
            $hash = hash($info['passwordHash'], pack('V', $i).$hash, true);
        }

        return self::fit(hash($info['passwordHash'], $hash.$blockKey, true), $info['passwordKeyBits'] / 8);
    }

    private static function iv(array $info, string $blockKey): string
    {
        return self::fit(hash($info['hash'], $info['salt'].$blockKey, true), $info['blockSize']);
    }

    private static function fit(string $bytes, int $length): string
    {
        return substr(str_pad($bytes, $length, "\x36"), 0, $length);
    }

    private static function aesDecrypt(string $cipherText, string $key, string $iv): string
    {
        $plain = openssl_decrypt(
            $cipherText,
            'aes-'.(strlen($key) * 8).'-cbc',
            $key,
            OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING,
            $iv
        );

        if ($plain === false) {
            throw new RuntimeException('AES decryption failed');
        }

        return $plain;
    }
}
