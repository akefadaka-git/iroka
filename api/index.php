<?php
declare(strict_types=1);

/*
 * IROKA W1 shared-host API. No Composer/runtime daemon required.
 * Secrets are read from process environment or a private file outside httpdocs.
 */
const COOKIE_NAME = 'iroka_session';
const MAX_BODY_BYTES = 65536;
const MAX_MESSAGE_CHARS = 20000;

function env_value(string $key, ?string $default = null): ?string {
    $value = getenv($key);
    return ($value === false || $value === '') ? $default : $value;
}
function load_private_environment(): void {
    $path = env_value('IROKA_ENV_FILE', dirname(__DIR__, 2) . '/private/iroka.env');
    if ($path && is_file($path) && is_readable($path)) {
    foreach (file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
        $line = trim($line);
        if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) continue;
        [$key, $value] = explode('=', $line, 2);
        $key = trim($key); $value = trim($value);
        if (!preg_match('/^[A-Z][A-Z0-9_]*$/', $key) || getenv($key) !== false) continue;
        if (strlen($value) >= 2 && (($value[0] === '"' && str_ends_with($value, '"')) || ($value[0] === "'" && str_ends_with($value, "'")))) {
            $value = substr($value, 1, -1);
        }
        putenv($key . '=' . $value);
        $_ENV[$key] = $value;
    }
    }
    $timezone = env_value('APP_TIMEZONE', 'Africa/Addis_Ababa');
    if ($timezone && in_array($timezone, DateTimeZone::listIdentifiers(), true)) date_default_timezone_set($timezone);
}
function iso_timestamp(?string $value): ?string {
    if ($value === null || $value === '') return null;
    try {
        $utc = new DateTimeImmutable($value, new DateTimeZone('UTC'));
        $zone = new DateTimeZone(env_value('APP_TIMEZONE', 'Africa/Addis_Ababa') ?? 'Africa/Addis_Ababa');
        return $utc->setTimezone($zone)->format('Y-m-d\\TH:i:sP');
    } catch (Throwable $e) {
        return null;
    }
}
function db(): PDO {
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;
    $host = env_value('DB_HOST'); $name = env_value('DB_NAME');
    $user = env_value('DB_USER'); $pass = env_value('DB_PASSWORD');
    if (!$host || !$name || !$user || $pass === null) throw new RuntimeException('database_configuration_missing');
    if (!extension_loaded('pdo_mysql') || !extension_loaded('mbstring') || !in_array('argon2id', password_algos(), true)) {
        throw new RuntimeException('required_php_extensions_missing');
    }
    $production = env_value('IROKA_ENV', 'production') === 'production';
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_STRINGIFY_FETCHES => false,
    ];
    if ($production) {
        $ca = env_value('DB_SSL_CA');
        if (!$ca || !is_file($ca) || !is_readable($ca)) throw new RuntimeException('database_tls_ca_required');
        if (!defined('PDO::MYSQL_ATTR_SSL_CA') || !defined('PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT')) throw new RuntimeException('pdo_mysql_tls_unavailable');
        $options[PDO::MYSQL_ATTR_SSL_CA] = $ca;
        $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = true;
    }
    $dsn = 'mysql:host=' . $host . ';port=' . (env_value('DB_PORT', '3306')) . ';dbname=' . $name . ';charset=utf8mb4';
    $pdo = new PDO($dsn, $user, $pass, $options);
    if ($production) {
        $tls = $pdo->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'")->fetch(PDO::FETCH_ASSOC);
        if (!$tls || empty($tls['Value'])) throw new RuntimeException('database_tls_not_active');
    }
    $serverVersion = (string)$pdo->query('SELECT VERSION()')->fetchColumn();
    $numericVersion = preg_replace('/[^0-9.].*$/', '', $serverVersion);
    if (stripos($serverVersion, 'MariaDB') !== false || $numericVersion !== '8.0.32') {
        throw new RuntimeException('mysql_8_0_32_required');
    }
    $pdo->exec("SET time_zone = '+00:00'");
    return $pdo;
}
function json_response(array $body, int $status = 200, array $headers = []): never {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    foreach ($headers as $name => $value) header($name . ': ' . $value, true);
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}
function fail(int $status, string $code): never { json_response(['error' => $code], $status); }
function body(): array {
    $raw = file_get_contents('php://input', false, null, 0, MAX_BODY_BYTES + 1);
    if ($raw === false || strlen($raw) > MAX_BODY_BYTES) fail(413, 'request_body_too_large');
    if ($raw === '' || $raw === false) return [];
    $data = json_decode($raw, true);
    if (!is_array($data)) fail(400, 'invalid_json_body');
    return $data;
}
function uuid(): string {
    $b = random_bytes(16); $b[6] = chr((ord($b[6]) & 0x0f) | 0x40); $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
    $h = bin2hex($b); return substr($h,0,8).'-'.substr($h,8,4).'-'.substr($h,12,4).'-'.substr($h,16,4).'-'.substr($h,20);
}
function token_digest(string $token): string { return hash('sha256', $token, true); }
function email_digest(string $email): string { return hash('sha256', strtolower(trim($email)), true); }
function now_utc(): string { return gmdate('Y-m-d H:i:s'); }
function require_origin(): void {
    $expected = rtrim((string)env_value('PUBLIC_ORIGIN'), '/');
    $origin = rtrim((string)($_SERVER['HTTP_ORIGIN'] ?? ''), '/');
    if ($expected === '' || $origin === '') fail(403, 'origin_required');
    if (!hash_equals($expected, $origin)) fail(403, 'origin_not_allowed');
}
function session_token(): ?string {
    $token = $_COOKIE[COOKIE_NAME] ?? '';
    return is_string($token) && preg_match('/^[A-Za-z0-9_-]{32,64}$/', $token) ? $token : null;
}
function principal(bool $allow_password_change = true): array {
    $token = session_token();
    if (!$token) fail(401, 'authentication_required');
    $q = db()->prepare("SELECT u.id,u.email,u.display_name,CASE WHEN oi.user_id IS NULL THEN u.`role` ELSE 'owner' END AS `role`,u.status,u.must_change_password FROM sessions s JOIN users u ON u.id=s.user_id LEFT JOIN owner_identity oi ON oi.user_id=u.id WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>UTC_TIMESTAMP(6) AND u.status='active' LIMIT 1");
    $q->execute([token_digest($token)]); $user = $q->fetch();
    if (!$user) fail(401, 'invalid_or_expired_session');
    $user['must_change_password'] = (bool)$user['must_change_password'];
    if (!$allow_password_change && $user['must_change_password']) fail(428, 'password_change_required');
    return $user;
}
function require_admin(array $user): void { if (!in_array($user['role'], ['owner','admin'], true)) fail(403, 'administrator_permission_required'); }
function require_owner(array $user): void { if ($user['role'] !== 'owner') fail(403, 'owner_permission_required'); }
function valid_email(string $email): bool { return strlen($email) <= 254 && filter_var($email, FILTER_VALIDATE_EMAIL) !== false && !preg_match('/\s/', $email); }
function password_hash_iroka(string $password): string {
    if (!defined('PASSWORD_ARGON2ID')) throw new RuntimeException('argon2id_unavailable');
    $hash = password_hash($password, PASSWORD_ARGON2ID);
    if ($hash === false) throw new RuntimeException('password_hash_failed');
    return $hash;
}
function audit(?string $actor, string $action, string $target_type, ?string $target_id, string $outcome = 'allowed'): void {
    $q = db()->prepare('INSERT INTO audit_events(id,actor_id,action,target_type,target_id,outcome,created_at) VALUES(?,?,?,?,?,?,UTC_TIMESTAMP(6))');
    $q->execute([uuid(), $actor, $action, $target_type, $target_id, $outcome]);
}
function audit_tx(PDO $pdo, ?string $actor, string $action, string $target_type, ?string $target_id, string $outcome = 'allowed'): void {
    $q = $pdo->prepare('INSERT INTO audit_events(id,actor_id,action,target_type,target_id,outcome,created_at) VALUES(?,?,?,?,?,?,UTC_TIMESTAMP(6))');
    $q->execute([uuid(), $actor, $action, $target_type, $target_id, $outcome]);
}
function cookie(string $token, int $max_age): string {
    $secure = env_value('IROKA_ENV', 'production') === 'production';
    return COOKIE_NAME . '=' . $token . '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' . $max_age . ($secure ? '; Secure' : '');
}
function limited(string $email): bool {
    $q = db()->prepare("SELECT COUNT(*) FROM login_attempts WHERE email_hash=? AND succeeded=0 AND attempted_at>UTC_TIMESTAMP(6)-INTERVAL 15 MINUTE");
    $q->execute([email_digest($email)]); return (int)$q->fetchColumn() >= 10;
}
function record_attempt(string $email, bool $success): void {
    $q = db()->prepare('INSERT INTO login_attempts(id,email_hash,succeeded,attempted_at) VALUES(?,?,?,UTC_TIMESTAMP(6))');
    $q->execute([uuid(), email_digest($email), $success ? 1 : 0]);
}
function id_param(string $value): string {
    if (!preg_match('/^[0-9a-fA-F-]{36}$/', $value)) fail(400, 'invalid_identifier');
    return strtolower($value);
}
function route(): void {
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    if ($method === 'GET' && $path === '/health/live') json_response(['status'=>'live']);
    if ($method === 'GET' && $path === '/health/ready') {
        try { db()->query('SELECT 1'); json_response(['status'=>'ready']); }
        catch (Throwable $e) { json_response(['status'=>'not_ready'], 503); }
    }
    if ($method === 'POST' && $path === '/v1/auth/login') {
        require_origin(); $in = body();
        $email = strtolower(trim((string)($in['email'] ?? ''))); $password = (string)($in['password'] ?? '');
        if (strlen($email)>254 || strlen($password)>1024) fail(400, 'invalid_credentials');
        if (limited($email)) fail(429, 'too_many_sign_in_attempts');
        $q = db()->prepare("SELECT u.id,u.email,u.display_name,u.password_hash,CASE WHEN oi.user_id IS NULL THEN u.`role` ELSE 'owner' END AS `role`,u.must_change_password FROM users u LEFT JOIN owner_identity oi ON oi.user_id=u.id WHERE u.email=? AND u.status='active' LIMIT 1");
        $q->execute([$email]); $u = $q->fetch();
        if (!$u || !password_verify($password, $u['password_hash'])) {
            record_attempt($email, false); fail(401, 'invalid_email_or_password');
        }
        record_attempt($email, true);
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $ttl = max(1, min(24, (int)env_value('SESSION_TTL_HOURS', '12')));
        $pdo=db(); $pdo->beginTransaction();
        try {
            $q = $pdo->prepare('INSERT INTO sessions(id,user_id,token_hash,created_at,expires_at) VALUES(?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL ? HOUR)');
            $q->execute([uuid(), $u['id'], token_digest($token), $ttl]);
            audit_tx($pdo, $u['id'], 'identity.login', 'session', null);
            $pdo->commit();
        } catch(Throwable $e) {
            if($pdo->inTransaction()) $pdo->rollBack();
            throw $e;
        }
        setcookie(COOKIE_NAME, $token, ['expires'=>time()+$ttl*3600,'path'=>'/','secure'=>env_value('IROKA_ENV','production')==='production','httponly'=>true,'samesite'=>'Strict']);
        json_response(['user'=>['id'=>$u['id'],'email'=>$u['email'],'display_name'=>$u['display_name'],'role'=>$u['role'],'must_change_password'=>(bool)$u['must_change_password']]]);
    }
    if ($method === 'POST' && $path === '/v1/auth/logout') {
        require_origin(); $token=session_token();
        if ($token) { $q=db()->prepare('UPDATE sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE token_hash=? AND revoked_at IS NULL'); $q->execute([token_digest($token)]); }
        setcookie(COOKIE_NAME, '', ['expires'=>1,'path'=>'/','secure'=>env_value('IROKA_ENV','production')==='production','httponly'=>true,'samesite'=>'Strict']);
        json_response(['ok'=>true]);
    }
    if ($method === 'GET' && $path === '/v1/me') {
        $u=principal(); json_response(['user'=>['id'=>$u['id'],'email'=>$u['email'],'display_name'=>$u['display_name'],'role'=>$u['role'],'must_change_password'=>$u['must_change_password']]]);
    }
    if ($method === 'POST' && $path === '/v1/auth/change-password') {
        require_origin(); $u=principal(); $in=body(); $current=(string)($in['current_password']??''); $next=(string)($in['new_password']??'');
        if (mb_strlen($next)<14 || strlen($next)>1024) fail(400,'new_password_policy_failed');
        $q=db()->prepare('SELECT password_hash FROM users WHERE id=?'); $q->execute([$u['id']]); $old=$q->fetchColumn();
        if (!$old || !password_verify($current,(string)$old)) fail(401,'current_password_invalid');
        $hash=password_hash_iroka($next); $token=session_token(); $pdo=db(); $pdo->beginTransaction();
        try {
            $q=$pdo->prepare('UPDATE users SET password_hash=?,must_change_password=0,updated_at=UTC_TIMESTAMP(6) WHERE id=?'); $q->execute([$hash,$u['id']]);
            $q=$pdo->prepare('UPDATE sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE user_id=? AND revoked_at IS NULL AND token_hash<>?'); $q->execute([$u['id'],token_digest((string)$token)]);
            audit_tx($pdo,$u['id'],'identity.password.change','user',$u['id']); $pdo->commit();
        } catch(Throwable $e) { if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
        json_response(['ok'=>true]);
    }
    if ($method === 'GET' && $path === '/v1/conversations') {
        $u=principal(false); $q=db()->prepare('SELECT id,title,created_at,updated_at FROM conversations WHERE owner_id=? ORDER BY updated_at DESC LIMIT 100'); $q->execute([$u['id']]);
        $items=$q->fetchAll();
        foreach($items as &$item) { $item['created_at']=iso_timestamp($item['created_at']); $item['updated_at']=iso_timestamp($item['updated_at']); }
        unset($item);
        json_response(['items'=>$items]);
    }
    if ($method === 'POST' && $path === '/v1/conversations') {
        require_origin(); $u=principal(false); $in=body(); $title=trim((string)($in['title']??'New conversation'));
        $title=mb_substr($title,0,120); if($title==='')fail(400,'conversation_title_required');
        $id=uuid(); $pdo=db(); $pdo->beginTransaction();
        try {
            $q=$pdo->prepare('INSERT INTO conversations(id,owner_id,title,created_at,updated_at) VALUES(?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))');
            $q->execute([$id,$u['id'],$title]);
            audit_tx($pdo,$u['id'],'workspace.conversation.create','conversation',$id);
            $pdo->commit();
        } catch(Throwable $e) {
            if($pdo->inTransaction()) $pdo->rollBack();
            throw $e;
        }
        json_response(['id'=>$id,'title'=>$title],201);
    }
    if (preg_match('#^/v1/conversations/([0-9a-fA-F-]{36})/messages$#',$path,$m)) {
        $cid=id_param($m[1]); $u=principal(false);
        if($method==='GET') {
            $owner=db()->prepare('SELECT 1 FROM conversations WHERE id=? AND owner_id=?');
            $owner->execute([$cid,$u['id']]);
            if(!$owner->fetchColumn()) fail(404,'conversation_not_found');
            $q=db()->prepare('SELECT id,`role`,content,created_at FROM messages WHERE conversation_id=? ORDER BY created_at ASC LIMIT 500');
            $q->execute([$cid]); $items=$q->fetchAll();
            foreach($items as &$item) $item['created_at']=iso_timestamp($item['created_at']);
            unset($item); json_response(['items'=>$items]);
        }
        if($method==='POST') {
            require_origin(); $in=body(); $content=trim((string)($in['content']??''));
            if($content==='' || mb_strlen($content)>MAX_MESSAGE_CHARS)fail(400,'message_length_invalid');
            $pdo=db(); $pdo->beginTransaction();
            try {
                $q=$pdo->prepare('SELECT id FROM conversations WHERE id=? AND owner_id=? FOR UPDATE'); $q->execute([$cid,$u['id']]);
                if(!$q->fetch()) { $pdo->rollBack(); fail(404,'conversation_not_found'); }
                $mid=uuid(); $q=$pdo->prepare("INSERT INTO messages(id,conversation_id,sender_id,`role`,content,created_at) VALUES(?,?,?,'user',?,UTC_TIMESTAMP(6))"); $q->execute([$mid,$cid,$u['id'],$content]);
                $q=$pdo->prepare('UPDATE conversations SET updated_at=UTC_TIMESTAMP(6) WHERE id=?'); $q->execute([$cid]); $pdo->commit();
                json_response(['message'=>['id'=>$mid,'role'=>'user','content'=>$content],'assistant'=>null,'assistant_status'=>'provider_not_configured'],201);
            } catch(Throwable $e) { if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
        }
    }
    if ($method === 'GET' && $path === '/v1/admin/overview') {
        $u=principal(false); require_admin($u);
        $users=(int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn();
        $sessions=(int)db()->query('SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6)')->fetchColumn();
        $conversations=(int)db()->query('SELECT COUNT(*) FROM conversations')->fetchColumn();
        json_response(['users'=>$users,'active_sessions'=>$sessions,'conversations'=>$conversations]);
    }
    if ($method === 'GET' && $path === '/v1/admin/users') {
        $u=principal(false); require_admin($u);
        $items=db()->query("SELECT u.id,u.email,u.display_name,CASE WHEN oi.user_id IS NULL THEN u.`role` ELSE 'owner' END AS `role`,u.status,u.must_change_password,u.created_at FROM users u LEFT JOIN owner_identity oi ON oi.user_id=u.id ORDER BY u.created_at DESC LIMIT 200")->fetchAll();
        foreach($items as &$item) { $item['must_change_password']=(bool)$item['must_change_password']; $item['created_at']=iso_timestamp($item['created_at']); }
        unset($item);
        audit($u['id'],'admin.users.read','users',null); json_response(['items'=>$items]);
    }
    if ($method === 'GET' && $path === '/v1/admin/audit') {
        $u=principal(false); require_admin($u);
        $items=db()->query('SELECT id,actor_id,action,target_type,target_id,outcome,created_at FROM audit_events ORDER BY created_at DESC LIMIT 200')->fetchAll();
        foreach($items as &$item) $item['created_at']=iso_timestamp($item['created_at']);
        unset($item); json_response(['items'=>$items]);
    }
    if ($method === 'POST' && $path === '/v1/admin/users') {
        require_origin(); $actor=principal(false); require_owner($actor); $in=body();
        $email=strtolower(trim((string)($in['email']??''))); $display=trim((string)($in['display_name']??'')); $role=(string)($in['role']??''); $temp=(string)($in['temporary_password']??'');
        if(!valid_email($email)||$display===''||mb_strlen($display)>120||!in_array($role,['admin','user','auditor'],true)||mb_strlen($temp)<14||strlen($temp)>1024)fail(400,'user_input_policy_failed');
        $id=uuid(); $hash=password_hash_iroka($temp); $pdo=db(); $pdo->beginTransaction();
        try {
            $q=$pdo->prepare("INSERT INTO users(id,email,display_name,password_hash,`role`,status,must_change_password,created_at,updated_at) VALUES(?,?,?,?,?,'active',1,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))");
            $q->execute([$id,$email,$display,$hash,$role]); audit_tx($pdo,$actor['id'],'admin.user.create','user',$id); $pdo->commit();
        } catch(PDOException $e) { if($pdo->inTransaction())$pdo->rollBack(); if((string)$e->getCode()==='23000')fail(409,'email_already_exists'); throw $e; }
        json_response(['id'=>$id,'email'=>$email,'role'=>$role,'status'=>'active','must_change_password'=>true],201);
    }
    if (preg_match('#^/v1/admin/users/([0-9a-fA-F-]{36})/role$#',$path,$m) && $method==='PATCH') {
        require_origin(); $actor=principal(false); require_owner($actor); $target=id_param($m[1]); $in=body(); $role=(string)($in['role']??'');
        if($target===$actor['id']||!in_array($role,['admin','user','auditor'],true))fail(400,'role_change_not_allowed');
        $pdo=db(); $pdo->beginTransaction();
        try {
            $q=$pdo->prepare('SELECT id FROM users WHERE id=? FOR UPDATE'); $q->execute([$target]); $old=$q->fetch();
            if(!$old)fail(404,'user_not_found');
            $q=$pdo->prepare('SELECT 1 FROM owner_identity WHERE user_id=?'); $q->execute([$target]); if($q->fetchColumn())fail(403,'owner_role_is_immutable');
            $q=$pdo->prepare('UPDATE users SET `role`=?,updated_at=UTC_TIMESTAMP(6) WHERE id=?'); $q->execute([$role,$target]);
            $q=$pdo->prepare('UPDATE sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE user_id=? AND revoked_at IS NULL'); $q->execute([$target]);
            audit_tx($pdo,$actor['id'],'admin.user.role.change','user',$target); $pdo->commit();
        } catch(Throwable $e) { if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
        json_response(['ok'=>true,'id'=>$target,'role'=>$role]);
    }
    if (preg_match('#^/v1/admin/users/([0-9a-fA-F-]{36})/status$#',$path,$m) && $method==='PATCH') {
        require_origin(); $actor=principal(false); require_owner($actor); $target=id_param($m[1]); $in=body(); $status=(string)($in['status']??'');
        if($target===$actor['id']||!in_array($status,['active','suspended'],true))fail(400,'status_change_not_allowed');
        $pdo=db(); $pdo->beginTransaction();
        try {
            $q=$pdo->prepare('SELECT id FROM users WHERE id=? FOR UPDATE'); $q->execute([$target]); $old=$q->fetch();
            if(!$old)fail(404,'user_not_found');
            $q=$pdo->prepare('SELECT 1 FROM owner_identity WHERE user_id=?'); $q->execute([$target]); if($q->fetchColumn())fail(403,'owner_status_is_immutable');
            $q=$pdo->prepare('UPDATE users SET status=?,updated_at=UTC_TIMESTAMP(6) WHERE id=?'); $q->execute([$status,$target]);
            if($status==='suspended') { $q=$pdo->prepare('UPDATE sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE user_id=? AND revoked_at IS NULL'); $q->execute([$target]); }
            audit_tx($pdo,$actor['id'],'admin.user.status.change','user',$target); $pdo->commit();
        } catch(Throwable $e) { if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
        json_response(['ok'=>true,'id'=>$target,'status'=>$status]);
    }
    if (preg_match('#^/v1/admin/users/([0-9a-fA-F-]{36})/sessions/revoke$#',$path,$m) && $method==='POST') {
        require_origin(); $actor=principal(false); require_owner($actor); $target=id_param($m[1]); $pdo=db(); $pdo->beginTransaction();
        try {
            $q=$pdo->prepare("SELECT u.id FROM users u WHERE u.id=? AND NOT EXISTS (SELECT 1 FROM owner_identity oi WHERE oi.user_id=u.id) FOR UPDATE"); $q->execute([$target]); if(!$q->fetch())fail(404,'managed_user_not_found');
            $q=$pdo->prepare('UPDATE sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE user_id=? AND revoked_at IS NULL'); $q->execute([$target]); $count=$q->rowCount();
            audit_tx($pdo,$actor['id'],'admin.user.sessions.revoke','user',$target); $pdo->commit();
        } catch(Throwable $e) { if($pdo->inTransaction())$pdo->rollBack(); throw $e; }
        json_response(['ok'=>true,'revoked_sessions'=>$count]);
    }
    fail(404, 'not_found');
}

if (PHP_SAPI === 'cli' && in_array('--bootstrap-owner', $argv ?? [], true)) {
    load_private_environment();
    $email=strtolower(trim((string)env_value('IROKA_BOOTSTRAP_ADMIN_EMAIL')));
    $password=(string)env_value('IROKA_BOOTSTRAP_ADMIN_PASSWORD');
    if(!valid_email($email)||mb_strlen($password)<14||strlen($password)>1024) { fwrite(STDERR,"Valid IROKA_BOOTSTRAP_ADMIN_EMAIL and a 14-1024 character IROKA_BOOTSTRAP_ADMIN_PASSWORD are required.\n"); exit(2); }
    $pdo=db(); $pdo->beginTransaction();
    try {
        $existing=$pdo->query('SELECT user_id FROM owner_identity WHERE singleton_id=1 FOR UPDATE')->fetchColumn();
        if($existing) throw new RuntimeException('owner_already_exists');
        $ownerId=uuid();
        $q=$pdo->prepare("INSERT INTO users(id,email,display_name,password_hash,`role`,status,must_change_password,created_at,updated_at) VALUES(?,?,?,?,'user','active',0,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))");
        $q->execute([$ownerId,$email,explode('@',$email)[0],password_hash_iroka($password)]);
        $q=$pdo->prepare('INSERT INTO owner_identity(singleton_id,user_id,created_at) VALUES(1,?,UTC_TIMESTAMP(6))');
        $q->execute([$ownerId]);
        audit_tx($pdo,$ownerId,'identity.owner.bootstrap','user',$ownerId);
        $pdo->commit(); fwrite(STDOUT,"IROKA owner account created. Remove bootstrap variables immediately.\n"); exit(0);
    } catch(Throwable $e) { if($pdo->inTransaction())$pdo->rollBack(); fwrite(STDERR,"Owner bootstrap failed or an owner already exists. No credentials were printed.\n"); exit(1); }
}
load_private_environment();
try { route(); }
catch(Throwable $e) {
    error_log('IROKA API failure: ' . get_class($e));
    json_response(['error'=>'service_unavailable'], 500);
}
