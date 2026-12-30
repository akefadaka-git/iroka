<?php
declare(strict_types=1);
$dbName=getenv('DB_NAME');
if(!preg_match('/^[A-Za-z0-9_]+$/',$dbName)) exit(2);
$pdo=new PDO('mysql:host='.getenv('DB_HOST').';port='.(getenv('DB_PORT')?:'3306').';dbname='.$dbName.';charset=utf8mb4',getenv('DB_USER'),getenv('DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$runtimePassword='Iroka-CI-Runtime-Only-2026!';
$pdo->exec("CREATE USER IF NOT EXISTS 'iroka_runtime'@'%' IDENTIFIED BY '".$runtimePassword."'");
$grants=[
"GRANT SELECT, INSERT, UPDATE ON ".$dbName.".users TO 'iroka_runtime'@'%'",
"GRANT SELECT, INSERT, UPDATE ON ".$dbName.".sessions TO 'iroka_runtime'@'%'",
"GRANT SELECT, INSERT, UPDATE ON ".$dbName.".conversations TO 'iroka_runtime'@'%'",
"GRANT SELECT, INSERT ON ".$dbName.".messages TO 'iroka_runtime'@'%'",
"GRANT SELECT, INSERT ON ".$dbName.".audit_events TO 'iroka_runtime'@'%'",
"GRANT SELECT, INSERT ON ".$dbName.".login_attempts TO 'iroka_runtime'@'%'"
];
foreach($grants as $sql)$pdo->exec($sql);
echo "Runtime account created with table-scoped W1 grants.\n";
