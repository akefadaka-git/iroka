<?php
declare(strict_types=1);
$pdo=new PDO('mysql:host='.getenv('DB_HOST').';port='.(getenv('DB_PORT')?:'3306').';dbname='.getenv('DB_NAME').';charset=utf8mb4',getenv('DB_USER'),getenv('DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
try {
 $pdo->exec("INSERT INTO owner_identity(singleton_id,user_id) SELECT 1,id FROM users ORDER BY id LIMIT 1");
 fwrite(STDERR,"FAIL: runtime identity unexpectedly inserted Owner identity\n"); exit(1);
} catch(PDOException $e) {
 if(!in_array((string)$e->getCode(),['42000','1142'],true)) { fwrite(STDERR,"Unexpected database failure: ".get_class($e)."\n"); exit(2); }
}
$count=(int)$pdo->query("SELECT COUNT(*) FROM owner_identity WHERE singleton_id=1")->fetchColumn();
if($count!==1) { fwrite(STDERR,"Expected exactly one protected Owner identity; found ".$count."\n"); exit(3); }
echo "PASS: runtime identity cannot insert a second or replace the protected Owner identity.\n";
