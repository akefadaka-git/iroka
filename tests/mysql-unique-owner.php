<?php
declare(strict_types=1);
$pdo=new PDO('mysql:host='.getenv('DB_HOST').';port='.(getenv('DB_PORT')?:'3306').';dbname='.getenv('DB_NAME').';charset=utf8mb4',getenv('DB_USER'),getenv('DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$other=$pdo->query("SELECT id FROM users ORDER BY id LIMIT 1")->fetchColumn();
if(!$other) { fwrite(STDERR,"Owner bootstrap must run before the singleton constraint test.\n"); exit(1); }
try {
 $q=$pdo->prepare("INSERT INTO owner_identity(singleton_id,user_id) VALUES(1,?)");
 $q->execute([$other]);
 fwrite(STDERR,"FAIL: duplicate Owner identity unexpectedly inserted\n"); exit(2);
} catch(PDOException $e) {
 if((string)$e->getCode()!=='23000') { fwrite(STDERR,"Expected singleton primary key to reject duplicate Owner identity; received ".get_class($e)."\n"); exit(3); }
}
$count=(int)$pdo->query("SELECT COUNT(*) FROM owner_identity WHERE singleton_id=1")->fetchColumn();
if($count!==1) { fwrite(STDERR,"Expected exactly one Owner identity; found ".$count."\n"); exit(4); }
echo "PASS: singleton primary key enforces exactly one Owner identity even for migration identity.\n";
