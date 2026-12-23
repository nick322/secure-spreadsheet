<?php

namespace Nick\SecureSpreadsheet\Tests\Support;

use RuntimeException;

/**
 * Minimal reader for the OLE compound file (MS-CFB) container, for tests.
 *
 * Returns the streams in the root storage, read through the FAT or the
 * mini FAT. It loads the whole file in memory, so keep test files small.
 */
class CompoundFileReader
{
    private const END_OF_CHAIN = 0xFFFFFFFE;

    private const FREE_SECTOR = 0xFFFFFFFF;

    /**
     * @return array<string, string> stream name => contents
     */
    public static function streams(string $file): array
    {
        $bytes = file_get_contents($file);
        if ($bytes === false || substr($bytes, 0, 8) !== "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
            throw new RuntimeException('Not an OLE compound file');
        }

        $sectorSize = 1 << self::uint16($bytes, 30);
        $miniSectorSize = 1 << self::uint16($bytes, 32);
        $miniCutoff = self::uint32($bytes, 56);

        $sector = function (int $index) use ($bytes, $sectorSize): string {
            return substr($bytes, ($index + 1) * $sectorSize, $sectorSize);
        };

        // DIFAT: 109 entries in the header, then a chain of DIFAT sectors.
        $fatSectors = [];
        for ($i = 0; $i < 109; $i++) {
            $fatSectors[] = self::uint32($bytes, 76 + $i * 4);
        }
        $difat = self::uint32($bytes, 68);
        while ($difat !== self::END_OF_CHAIN && $difat !== self::FREE_SECTOR) {
            $entries = array_values(unpack('V*', $sector($difat)));
            $difat = array_pop($entries);
            $fatSectors = array_merge($fatSectors, $entries);
        }

        $fat = [];
        foreach ($fatSectors as $fatSector) {
            if ($fatSector === self::FREE_SECTOR) {
                continue;
            }
            $fat = array_merge($fat, array_values(unpack('V*', $sector($fatSector))));
        }

        $readChain = function (int $start) use ($fat, $sector): string {
            $data = '';
            for ($i = $start, $guard = 0; $i !== self::END_OF_CHAIN; $i = $fat[$i]) {
                if (! isset($fat[$i]) || $guard++ > count($fat)) {
                    throw new RuntimeException('Broken FAT chain');
                }
                $data .= $sector($i);
            }

            return $data;
        };

        $directory = $readChain(self::uint32($bytes, 48));
        $miniFat = [];
        if (self::uint32($bytes, 64) > 0) {
            $miniFat = array_values(unpack('V*', $readChain(self::uint32($bytes, 60))));
        }

        $miniStream = '';
        $entries = [];
        for ($offset = 0; $offset + 128 <= strlen($directory); $offset += 128) {
            $entry = substr($directory, $offset, 128);
            $type = ord($entry[66]);
            $nameLength = self::uint16($entry, 64);
            if ($type === 0 || $nameLength < 2) {
                continue;
            }

            $name = iconv('UTF-16LE', 'UTF-8', substr($entry, 0, $nameLength - 2));
            $start = self::uint32($entry, 116);
            $size = self::uint32($entry, 120);

            if ($type === 5) {
                // Root entry: its stream is the container of all mini streams.
                $miniStream = $size > 0 ? substr($readChain($start), 0, $size) : '';
            } elseif ($type === 2) {
                $entries[$name] = [$start, $size];
            }
        }

        $streams = [];
        foreach ($entries as $name => $entry) {
            list($start, $size) = $entry;

            if ($size >= $miniCutoff) {
                $streams[$name] = substr($readChain($start), 0, $size);

                continue;
            }

            $data = '';
            for ($i = $start, $guard = 0; $size > 0 && $i !== self::END_OF_CHAIN; $i = $miniFat[$i]) {
                if (! isset($miniFat[$i]) || $guard++ > count($miniFat)) {
                    throw new RuntimeException('Broken mini FAT chain');
                }
                $data .= substr($miniStream, $i * $miniSectorSize, $miniSectorSize);
            }
            $streams[$name] = substr($data, 0, $size);
        }

        return $streams;
    }

    private static function uint16(string $bytes, int $offset): int
    {
        return unpack('v', substr($bytes, $offset, 2))[1];
    }

    private static function uint32(string $bytes, int $offset): int
    {
        return unpack('V', substr($bytes, $offset, 4))[1];
    }
}
