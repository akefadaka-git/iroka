<?php
declare(strict_types=1);
$pdo=new PDO('mysql:host='.getenv('DB_HOST').';port='.(getenv('DB_PORT')?:'3306').';dbname='.getenv('DB_NAME').';charset=utf8mb4',getenv('DB_USER'),getenv('DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$id=sprintf('%s-%s-%s-%s-%s',bin2hex(random_bytes(4)),bin2hex(random_bytes(2)),bin2hex(random_bytes(2)),bin2hex(random_bytes(2)),bin2hex(random_bytes(6)));
try {
 $q=$pdo->prepare("INSERT INTO users(id,email,display_name,password_hash,role,status) VALUES(?,?,?,'not-a-real-password-hash','owner','active')");
 $q->execute([$id,'second-owner-'.bin2hex(random_bytes(3)).'@example.test','Second Owner']);
 fwrite(STDERR,"FAIL: second owner unexpectedly inserted\n"); exit(1);
} catch(PDOException $e) {
 if((string)$e->getCode()!=='23000') { fwrite(STDERR,"Unexpected database failure: ".get_class($e)."\n"); exit(2); }
}
$count=(int)$pdo->query("SELECT COUNT(*) FROM users WHERE role='owner'")->fetchColumn();
if($count!==1) { fwrite(STDERR,"Expected exactly one owner; found ".$count."\n"); exit(3); }
echo "PASS: MySQL unique generated-column constraint enforces exactly one owner.\n";
