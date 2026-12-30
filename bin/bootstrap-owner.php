<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
putenv('IROKA_ENV_FILE=' . dirname(__DIR__, 2) . '/private/iroka-bootstrap.env');
$argv = ['bootstrap-owner.php', '--bootstrap-owner'];
require dirname(__DIR__) . '/api/index.php';
