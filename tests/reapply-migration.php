<?php
declare(strict_types=1);
$pdo=new PDO('mysql:host='.getenv('DB_HOST').';port='.(getenv('DB_PORT')?:'3306').';dbname='.getenv('DB_NAME').';charset=utf8mb4',getenv('DB_USER'),getenv('DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$apply=require dirname(__DIR__).'/migrations/0001_initial.php';
if(!is_callable($apply)) { fwrite(STDERR,"Migration closure is invalid.\n"); exit(1); }
$apply($pdo);
$apply($pdo);
$tables=['users','sessions','conversations','messages','audit_events','login_attempts'];
$q=$pdo->prepare("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('users','sessions','conversations','messages','audit_events','login_attempts')");
$q->execute();
if((int)$q->fetchColumn()!==count($tables)) { fwrite(STDERR,"Idempotent DDL did not preserve all expected tables.\n"); exit(2); }
$triggerCount=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND TRIGGER_NAME IN ('iroka_users_owner_insert_guard','iroka_users_owner_update_guard')")->fetchColumn();
if($triggerCount!==2) { fwrite(STDERR,"Owner guard triggers are missing after retry.\n"); exit(3); }
echo "PASS: MySQL schema and Owner guard triggers can be safely re-applied after an interrupted ledger write.\n";
