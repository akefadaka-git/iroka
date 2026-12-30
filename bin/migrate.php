<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
function migration_env(string $key, ?string $default = null): ?string {
    $v = getenv($key); return ($v === false || $v === '') ? $default : $v;
}
$envPath = migration_env('IROKA_ENV_FILE', dirname(__DIR__, 2) . '/private/iroka-migrator.env');
if ($envPath && is_file($envPath) && is_readable($envPath)) {
    foreach (file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
        $line=trim($line); if($line===''||$line[0]==='#'||!str_contains($line,'='))continue;
        [$k,$v]=explode('=',$line,2); $k=trim($k); $v=trim($v);
        if(strlen($v)>=2 && (($v[0]==='"' && str_ends_with($v,'"')) || ($v[0]==="'" && str_ends_with($v,"'")))) $v=substr($v,1,-1);
        if(getenv($k)===false) putenv($k.'='.$v);
    }
}
$host=migration_env('DB_HOST'); $name=migration_env('DB_NAME'); $user=migration_env('DB_USER'); $pass=migration_env('DB_PASSWORD');
if(!$host||!$name||!$user||$pass===null) { fwrite(STDERR,"Database settings missing.\n"); exit(2); }
$opts=[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false];
if(migration_env('IROKA_ENV','production')==='production') {
    $ca=migration_env('DB_SSL_CA');
    if(!$ca||!is_file($ca)||!defined('PDO::MYSQL_ATTR_SSL_CA')||!defined('PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT')) { fwrite(STDERR,"Verified MySQL TLS CA configuration is required.\n"); exit(2); }
    $opts[PDO::MYSQL_ATTR_SSL_CA]=$ca; $opts[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT]=true;
}
$pdo=new PDO('mysql:host='.$host.';port='.migration_env('DB_PORT','3306').';dbname='.$name.';charset=utf8mb4',$user,$pass,$opts);
if(migration_env('IROKA_ENV','production')==='production') {
    $tls=$pdo->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'")->fetch(PDO::FETCH_ASSOC);
    if(!$tls || empty($tls['Value'])) { fwrite(STDERR,"MySQL TLS is not active; refusing schema operations.\n"); exit(2); }
}
$serverVersion=(string)$pdo->query('SELECT VERSION()')->fetchColumn();
$numericVersion=preg_replace('/[^0-9.].*$/','',$serverVersion);
if(stripos($serverVersion,'MariaDB')!==false || $numericVersion !== '8.0.32') {
    fwrite(STDERR,"Exactly MySQL 8.0.32 is required; MariaDB and other versions are not validated.\n"); exit(2);
}
$pdo->exec("SET time_zone = '+00:00'");
$pdo->exec("CREATE TABLE IF NOT EXISTS schema_migrations (migration VARCHAR(190) NOT NULL PRIMARY KEY, applied_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)) ENGINE=InnoDB");
$files=glob(dirname(__DIR__).'/migrations/*.php') ?: []; sort($files,SORT_STRING);
foreach($files as $file) {
    $migration=basename($file);
    $check=$pdo->prepare('SELECT 1 FROM schema_migrations WHERE migration=?'); $check->execute([$migration]);
    if($check->fetchColumn()) { fwrite(STDOUT,"SKIP ".$migration."\n"); continue; }
    fwrite(STDOUT,"APPLY ".$migration."\n");
    $apply=require $file;
    if(!is_callable($apply)) { fwrite(STDERR,"Invalid migration: ".$migration."\n"); exit(3); }
    try {
        $apply($pdo);
        $record=$pdo->prepare('INSERT INTO schema_migrations(migration) VALUES(?)'); $record->execute([$migration]);
        fwrite(STDOUT,"APPLIED ".$migration."\n");
    } catch(Throwable $e) {
        $detail=$e instanceof PDOException ? " SQLSTATE ".$e->getCode().": ".$e->getMessage() : " ".$e->getMessage();
        fwrite(STDERR,"FAILED ".$migration." (safe to retry after inspection): ".get_class($e).$detail."\n"); exit(1);
    }
}
fwrite(STDOUT,"IROKA MySQL schema migration check complete.\n");
