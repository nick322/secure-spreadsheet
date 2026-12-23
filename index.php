<?php

require 'vendor/autoload.php';

use Nick\SecureSpreadsheet\Encrypt;

// output file
$test = new Encrypt;
$test->input('Book1.xlsx')
    ->password('111')
    ->output('bb2.xlsx');

// memory input and memory output: with nofile, input() takes the file contents
$test = new Encrypt(true);
$out = $test->input(file_get_contents('Book1.xlsx'))
    ->password('111')
    ->output();

// file input and memory output
$test = new Encrypt(true);
$out = $test->inputFile('Book1.xlsx')
    ->password('111')
    ->output();

// file input and memory output, with set temp path folder
$test = new Encrypt(true);
$out = $test->inputFile('Book1.xlsx')
    ->setTempPathFolder(__DIR__.DIRECTORY_SEPARATOR.'tmp')
    ->password('111')
    ->output();


// output file with set temp path folder
$test = new Encrypt;
$test->input('Book1.xlsx')
    ->setTempPathFolder(__DIR__.DIRECTORY_SEPARATOR.'tmp')
    ->password('111')
    ->output('bb4.xlsx');
