<?php

namespace Nick\SecureSpreadsheet;

use Exception;
use OLE;
use OLE_PPS_File;
use OLE_PPS_Root;
use RuntimeException;

class Encrypt
{
    private $data;

    private $password;

    private $noFile = false;

    private $tmpPathFolder = null;

    public function __construct(bool $nofile = false)
    {
        $this->noFile = $nofile;
    }

    /**
     * Set the spreadsheet to encrypt.
     *
     * With `new Encrypt()` this is a file path. With `new Encrypt(true)` this
     * is the file contents; use inputFile() to pass a path in that mode.
     */
    public function input(string $data)
    {
        if ($this->noFile) {
            $this->data = function () use ($data) {
                for ($i = 0; $i < strlen($data) / 4096; $i++) {
                    yield substr($data, $i * 4096, 4096);
                }
            };

            return $this;
        }

        return $this->inputFile($data);
    }

    /**
     * Read the spreadsheet from a file path, whatever the output mode is.
     *
     * Use it with `new Encrypt(true)` to read from a file and get the
     * encrypted result back from output() as a string.
     */
    public function inputFile(string $path)
    {
        $this->data = function () use ($path) {
            $fp = fopen($path, 'rb');
            if (! $fp) {
                throw new Exception('file not found');
            }
            while (! feof($fp)) {
                yield (string) fread($fp, 4096);
            }
            fclose($fp);
        };

        return $this;
    }

    public function password(string $password)
    {
        $this->password = $password;

        return $this;
    }

    public function output(?string $filePath = null)
    {
        if (! $this->noFile && is_null($filePath)) {
            throw new Exception('Output Filepath cannot be NULL when NOFILE is False');
        }

        $packageKey = unpack('C*', random_bytes(32));
        $encryptionInfo = EncryptionConfig::getDefaultEncryptionInfo($packageKey);

        $encryptedPackage = PackageEncryptor::encrypt(
            $encryptionInfo['package']['cipherAlgorithm'],
            $encryptionInfo['package']['cipherChaining'],
            $encryptionInfo['package']['hashAlgorithm'],
            $encryptionInfo['package']['blockSize'],
            $encryptionInfo['package']['saltValue'],
            $packageKey,
            $this->data,
            $this->tmpPathFolder
        );

        // Remove the temp files as soon as the output is written instead of
        // waiting for the PHP process to end, so long-running workers do not
        // pile up encrypted copies on disk.
        $outputTmp = null;

        try {
            $encryptionInfo['dataIntegrity'] = $this->createDataIntegrity($encryptionInfo, $packageKey, $encryptedPackage['tmpFile']);

            $key = CryptoHelper::convertPasswordToKey(
                $this->password,
                $encryptionInfo['key']['hashAlgorithm'],
                $encryptionInfo['key']['saltValue'],
                $encryptionInfo['key']['spinCount'],
                $encryptionInfo['key']['keyBits'],
                EncryptionConfig::BLOCK_KEYS['key']
            );

            $encryptionInfo['key']['encryptedKeyValue'] = CryptoHelper::crypt(
                true,
                $encryptionInfo['key']['cipherAlgorithm'],
                $encryptionInfo['key']['cipherChaining'],
                $key,
                $encryptionInfo['key']['saltValue'],
                $packageKey
            );

            $this->addVerifierHash($encryptionInfo);

            $encryptionInfoBuffer = EncryptionInfoBuilder::build($encryptionInfo);

            $OLE = new OLE_PPS_File(OLE::Asc2Ucs('EncryptionInfo'));
            if ($this->tmpPathFolder) {
                $OLE->setTempDir($this->tmpPathFolder);
            }
            $OLE->init();
            $OLE->append(pack('C*', ...$encryptionInfoBuffer));

            $OLE2 = new OLE_PPS_File(OLE::Asc2Ucs('EncryptedPackage'));
            if ($this->tmpPathFolder) {
                $OLE2->setTempDir($this->tmpPathFolder);
            }
            $OLE2->init();
            $package = fopen($encryptedPackage['tmpFile'], 'rb');
            if (! $package) {
                throw new RuntimeException('Failed to open temp file for reading');
            }
            try {
                while (! feof($package)) {
                    $buffer = fread($package, 1048576);
                    if ($buffer === false) {
                        throw new RuntimeException('Failed to read temp file');
                    }
                    if ($buffer !== '') {
                        $OLE2->append($buffer);
                    }
                }
            } finally {
                fclose($package);
            }

            $root = new OLE_PPS_Root(1000000000, 1000000000, [$OLE, $OLE2]);

            if ($this->noFile) {
                $outputTmp = new TempFileManager($this->tmpPathFolder);
                $filePath = $outputTmp->path('NOFILE');
            }

            $root->save($filePath);

            return file_get_contents($filePath);
        } finally {
            $encryptedPackage['tempFileManager']->cleanup();
            if ($outputTmp) {
                $outputTmp->cleanup();
            }
        }
    }

    private function createDataIntegrity(array $encryptionInfo, array $packageKey, string $tmpFile)
    {
        $hmacKey = unpack('C*', random_bytes(64));
        $hmacKeyIV = CryptoHelper::createIV(
            $encryptionInfo['package']['hashAlgorithm'],
            $encryptionInfo['package']['saltValue'],
            $encryptionInfo['package']['blockSize'],
            EncryptionConfig::BLOCK_KEYS['dataIntegrity']['hmacKey']
        );

        $encryptedHmacKey = CryptoHelper::crypt(
            true,
            $encryptionInfo['package']['cipherAlgorithm'],
            $encryptionInfo['package']['cipherChaining'],
            $packageKey,
            $hmacKeyIV,
            $hmacKey
        );

        $hmacValue = CryptoHelper::hmac($encryptionInfo['package']['hashAlgorithm'], $hmacKey, $tmpFile);

        $hmacValueIV = CryptoHelper::createIV(
            $encryptionInfo['package']['hashAlgorithm'],
            $encryptionInfo['package']['saltValue'],
            $encryptionInfo['package']['blockSize'],
            EncryptionConfig::BLOCK_KEYS['dataIntegrity']['hmacValue']
        );

        $encryptedHmacValue = CryptoHelper::crypt(
            true,
            $encryptionInfo['package']['cipherAlgorithm'],
            $encryptionInfo['package']['cipherChaining'],
            $packageKey,
            $hmacValueIV,
            $hmacValue
        );

        return [
            'encryptedHmacKey' => $encryptedHmacKey,
            'encryptedHmacValue' => $encryptedHmacValue,
        ];
    }

    private function addVerifierHash(array &$encryptionInfo)
    {
        $verifierHashInput = unpack('C*', random_bytes(16));

        $verifierHashInputKey = CryptoHelper::convertPasswordToKey(
            $this->password,
            $encryptionInfo['key']['hashAlgorithm'],
            $encryptionInfo['key']['saltValue'],
            $encryptionInfo['key']['spinCount'],
            $encryptionInfo['key']['keyBits'],
            EncryptionConfig::BLOCK_KEYS['verifierHash']['input']
        );

        $encryptionInfo['key']['encryptedVerifierHashInput'] = CryptoHelper::crypt(
            true,
            $encryptionInfo['key']['cipherAlgorithm'],
            $encryptionInfo['key']['cipherChaining'],
            $verifierHashInputKey,
            $encryptionInfo['key']['saltValue'],
            $verifierHashInput
        );

        $verifierHashValue = CryptoHelper::hash($encryptionInfo['key']['hashAlgorithm'], $verifierHashInput);

        $verifierHashValueKey = CryptoHelper::convertPasswordToKey(
            $this->password,
            $encryptionInfo['key']['hashAlgorithm'],
            $encryptionInfo['key']['saltValue'],
            $encryptionInfo['key']['spinCount'],
            $encryptionInfo['key']['keyBits'],
            EncryptionConfig::BLOCK_KEYS['verifierHash']['value']
        );

        $encryptionInfo['key']['encryptedVerifierHashValue'] = CryptoHelper::crypt(
            true,
            $encryptionInfo['key']['cipherAlgorithm'],
            $encryptionInfo['key']['cipherChaining'],
            $verifierHashValueKey,
            $encryptionInfo['key']['saltValue'],
            $verifierHashValue
        );
    }

    public function setTempPathFolder(string $path)
    {
        if (! is_writable($path)) {
            throw new RuntimeException('Temp dir not writable.');
        }

        $this->tmpPathFolder = $path;

        return $this;
    }
}
