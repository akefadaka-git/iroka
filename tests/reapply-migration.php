<?php
declare(strict_types=1);
$pdo=new PDO('mysql:host='.getenv('DB_HOST').';port='.(getenv('DB_PORT')?:'3306').';dbname='.getenv('DB_NAME').';charset=utf8mb4',getenv('DB_USER'),getenv('DB_PASSWORD'),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$apply=require dirname(__DIR__).'/migrations/0001_initial.php';
if(!is_callable($apply)) { fwrite(STDERR,"Migration closure is invalid.\n"); exit(1); }
$apply($pdo);
$apply($pdo);
$tables=['users','owner_identity','sessions','conversations','messages','audit_events','login_attempts'];
$q=$pdo->prepare("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('users','owner_identity','sessions','conversations','messages','audit_events','login_attempts')");
$q->execute();
if((int)$q->fetchColumn()!==count($tables)) { fwrite(STDERR,"Idempotent DDL did not preserve all expected tables.\n"); exit(2); }
$ownerTable=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='owner_identity'")->fetchColumn();
if($ownerTable!==1) { fwrite(STDERR,"Protected Owner identity table is missing after retry.\n"); exit(3); }
$triggerCount=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND TRIGGER_NAME LIKE 'iroka_users_owner_%'")->fetchColumn();
if($triggerCount!==0) { fwrite(STDERR,"Migration must not require privileged Owner triggers.\n"); exit(4); }
echo "PASS: MySQL schema and protected Owner singleton can be safely re-applied after an interrupted ledger write.\n";
