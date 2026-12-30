<?php
declare(strict_types=1);
$pdo=new PDO('mysql:host='.getenv('DB_HOST').';port='.(getenv('DB_PORT')?:'3306').';dbname='.getenv('DB_NAME').';charset=utf8mb4',getenv('DB_USER'),getenv('DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$forbidden=['DELETE FROM audit_events','SELECT * FROM schema_migrations',"INSERT INTO owner_identity(singleton_id,user_id) SELECT 1,id FROM users LIMIT 1","UPDATE owner_identity SET user_id=(SELECT id FROM users LIMIT 1)","UPDATE users SET email='tamper@example.test' WHERE id=(SELECT user_id FROM owner_identity WHERE singleton_id=1)"];
foreach($forbidden as $sql) {
    try { $pdo->query($sql); fwrite(STDERR,"Unexpected runtime privilege: ".$sql."\n"); exit(1); }
    catch(PDOException $e) { if(!in_array((string)$e->getCode(),['42000','1142','45000'],true)) { fwrite(STDERR,"Unexpected error while checking grants.\n"); exit(2); } }
}
echo "PASS: runtime cannot delete audit rows, read migration ledger, alter email identity or write the protected Owner singleton.\n";
