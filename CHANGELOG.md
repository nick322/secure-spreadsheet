## 1.0.0 (2022-08-04)

* First release

## 1.0.2 (2022-10-17)

* Add support for full memory processing instead of using files https://github.com/nick322/secure-spreadsheet/pull/1

## 1.0.3 (2022-10-20)

* Update Buffer.php  https://github.com/nick322/secure-spreadsheet/pull/2

## 1.0.4 (2022-12-5)

* Using the SimpleXMLElement https://github.com/nick322/secure-spreadsheet/pull/3

## 1.0.5 (2023-03-02)

* Support php 7.3 https://github.com/nick322/secure-spreadsheet/pull/4

## 1.0.6 (2023-06-08)

* Performance Tuning

## 1.0.7 (2023-06-11)

* Upgrade package and change php error_reporting

## 1.0.8 (2023-08-05)

* Fix for very slow encryption [#10](https://github.com/nick322/secure-spreadsheet/issues/10)
    . 
    Thanks for @jonathanbromley contribution.

## 1.0.10 (2023-09-20)

* Fix password is not accepted [#18](https://github.com/nick322/secure-spreadsheet/issues/18)

## 1.0.13 (2024-11-12)

* PHP 8.3 support [#27](https://github.com/nick322/secure-spreadsheet/issues/27)

## 1.0.14 (2024-12-27)

* PHP 8.4 support [#29](https://github.com/nick322/secure-spreadsheet/issues/29)

## 1.0.15 (2025-02-17)

* cleanup composer.json from redundant data; fix dependencies by @gggeek in [#30](https://github.com/nick322/secure-spreadsheet/pull/30)

## 1.0.16 (2025-07-17)

* Improve code organization and PHP 7.3 compatibility

## 1.0.17 (2025-11-25)

* Add PHP 8.5 to the testing matrix [#33](https://github.com/nick322/secure-spreadsheet/pull/33)

## 1.0.18 (2026-01-23)

* Fix tempnam error [#34](https://github.com/nick322/secure-spreadsheet/issues/34)

## 1.0.19 (2026-01-26)

* Set the temp dir for OLE_PPS_File [#34](https://github.com/nick322/secure-spreadsheet/issues/34)

## 1.0.20 (2026-12-23)

* Add `inputFile()` to read from a file path and get the result in memory with `new Encrypt(true)` [#39](https://github.com/nick322/secure-spreadsheet/pull/39)
* Remove temp files when `output()` finishes instead of when the PHP process ends [#39](https://github.com/nick322/secure-spreadsheet/pull/39)
* Fix README and index.php examples that passed a file path to `input()` with `new Encrypt(true)` [#39](https://github.com/nick322/secure-spreadsheet/pull/39)
* Require pear/ole ^1.0.1 [#39](https://github.com/nick322/secure-spreadsheet/pull/39)
* Declare ext-mbstring in composer.json (symfony/polyfill-mbstring also satisfies it) [#39](https://github.com/nick322/secure-spreadsheet/pull/39)
* PHP 8.6 support: add PHP 8.6 to the testing matrix [#39](https://github.com/nick322/secure-spreadsheet/pull/39)

## 1.0.21 (2026-12-23)

* Halve peak memory in file mode (about 2× the file size → about 1×) and halve temp disk use: the encrypted package is streamed into one temp file instead of being read back into memory [#40](https://github.com/nick322/secure-spreadsheet/pull/40)
* Tests now decrypt the output and compare it with the original bytes [#40](https://github.com/nick322/secure-spreadsheet/pull/40)

## 1.0.22 (2026-12-23)

* Encrypt large files about 7× faster (100 MB: 18 s → 2.5 s): the encryption loop works on strings instead of arrays of byte values [#41](https://github.com/nick322/secure-spreadsheet/pull/41)
