<?php

$nocsrf = true;
require_once('config.inc');
require_once('auth.inc');
require_once('/usr/local/pkg/kontrol_id.inc');

header('Cache-Control: no-store');
header('Content-Type: text/html; charset=utf-8');
session_name('KONTROLIDPORTAL');
session_set_cookie_params(array('secure'=>true, 'httponly'=>true, 'samesite'=>'Lax'));
session_start();
if (empty($_SESSION['csrf'])) {
	$_SESSION['csrf'] = bin2hex(random_bytes(24));
}

$settings = kontrol_id_get_settings();
$client_ip = $_SERVER['REMOTE_ADDR'] ?? '';
$error = '';
$success = '';
$network_active = false;
$network_pending = false;
$logged_out = false;
$redirect = $_POST['redirect'] ?? ($_GET['url'] ?? '');
if (!empty($redirect) && (filter_var($redirect, FILTER_VALIDATE_URL) === false ||
	!in_array(strtolower((string)parse_url($redirect, PHP_URL_SCHEME)), array('http','https'), true))) {
	$redirect = '';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
	if (!hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) {
		$error = 'A sessão expirou. Atualize a página e tente novamente.';
	} elseif (filter_var($client_ip, FILTER_VALIDATE_IP) === false) {
		$error = 'Não foi possível determinar o endereço desta estação.';
	} elseif (($_SERVER['HTTPS'] ?? '') !== 'on') {
		$error = 'Use o endereço HTTPS do portal para autenticar.';
	} elseif (isset($_POST['logout'])) {
		if (($_SESSION['network_ip'] ?? '') === $client_ip && !empty($_SESSION['network_token'])) {
			$db = kontrol_id_access_db();
			$stmt = $db->prepare('SELECT token FROM sessions WHERE ip=:ip');
			$stmt->bindValue(':ip', $client_ip, SQLITE3_TEXT);
			$row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
			if ($row && hash_equals($row['token'], hash('sha256', $_SESSION['network_token']))) {
				kontrol_id_access_revoke($client_ip);
			}
			$db->close();
		}
		unset($_SESSION['network_token'], $_SESSION['network_ip'], $_SESSION['network_confirmation']);
		$logged_out = true;
		$success = 'Sessão encerrada. O acesso será bloqueado novamente em alguns segundos.';
	} else {
		kontrol_id_ensure_storage();
		$db = new SQLite3(KONTROL_ID_DB);
		$db->busyTimeout(1000);
		$cutoff = time() - 300;
		$stmt = $db->prepare('SELECT COUNT(*) FROM auth_attempts WHERE ip=:ip AND attempted_at>:cutoff AND success=0');
		$stmt->bindValue(':ip', $client_ip, SQLITE3_TEXT);
		$stmt->bindValue(':cutoff', $cutoff, SQLITE3_INTEGER);
		$failures = (int)$stmt->execute()->fetchArray(SQLITE3_NUM)[0];
		if ($failures >= 10) {
			$error = 'Muitas tentativas de autenticação. Aguarde alguns minutos.';
		} else {
			$login = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
			$password = $_POST['password'] ?? '';
			$authcfg = kontrol_id_portal_backend($settings, $login, $username);
			$backend = $authcfg['name'] ?? '';
			$attributes = array('nas_identifier' => 'kontrol-id-' . gethostname());
			unset($_SESSION['ldapdn']);
			$authenticated = $authcfg && is_string($password) && $password !== '' &&
				authenticate_user($username, $password, $authcfg, $attributes);
			$allowed = false;
			if ($authenticated && ($authcfg['type'] ?? '') === 'ldap') {
				$allowed = kontrol_id_directory_authorized($username, $authcfg, $settings['ad_groups']);
				if ($allowed && $settings['portal_auth_mode'] === 'local_ad' && strpbrk($login, '@\\') !== false) {
					$username = kontrol_id_portal_qualified_account($authcfg, $login);
					$allowed = !empty($username);
				}
			} elseif ($authenticated) {
				$user = kontrol_id_extract_item(getUserEntry($username));
				$groups = is_array($user) ? local_user_get_groups($user, true) : array();
				$allowed = in_array($settings['local_group'], is_array($groups) ? $groups : array(), true);
			}

			$attempt = $db->prepare('INSERT INTO auth_attempts(ip,attempted_at,success) VALUES(:ip,:now,:success)');
			$attempt->bindValue(':ip', $client_ip, SQLITE3_TEXT);
			$attempt->bindValue(':now', time(), SQLITE3_INTEGER);
			$attempt->bindValue(':success', ($authenticated && $allowed) ? 1 : 0, SQLITE3_INTEGER);
			$attempt->execute();

			if ($authenticated && $allowed) {
				// Preserve the directory's spelling during authentication only.
				$username = mb_strtolower($username, 'UTF-8');
				$now = time();
				$network = kontrol_id_access_status($client_ip);
				if ($network['required']) {
					$_SESSION['network_token'] = kontrol_id_access_grant($client_ip, $username, $backend);
					$_SESSION['network_ip'] = $client_ip;
				} else {
					$stmt = $db->prepare('INSERT INTO portal_sessions(ip,username,backend,created_at,expires_at,revoked) ' .
						'VALUES(:ip,:username,:backend,:created,:expires,0) ON CONFLICT(ip) DO UPDATE SET ' .
						'username=excluded.username,backend=excluded.backend,created_at=excluded.created_at,' .
						'expires_at=excluded.expires_at,revoked=0');
					$stmt->bindValue(':ip', $client_ip, SQLITE3_TEXT);
					$stmt->bindValue(':username', $username, SQLITE3_TEXT);
					$stmt->bindValue(':backend', $backend, SQLITE3_TEXT);
					$stmt->bindValue(':created', $now, SQLITE3_INTEGER);
					$stmt->bindValue(':expires', $now + (int)$settings['portal_ttl'], SQLITE3_INTEGER);
					if (!$stmt->execute()) { throw new RuntimeException('Unable to save the portal session.'); }
				}
				syslog(LOG_AUTHPRIV | LOG_INFO, '[Kontrol-ID portal] Authorized source ' . $client_ip .
					' as ' . $username . ' through ' . $backend);
				session_regenerate_id(true);
				if ($network['required']) {
					$_SESSION['network_confirmation'] = array('username'=>$username, 'backend'=>$backend,
						'deadline'=>time() + 15, 'redirect'=>$redirect);
					$db->close();
					session_write_close();
					header('Location: /kontrol_id_portal.php?network=1&confirm=1', true, 303);
					exit;
				}
				$success = 'Autenticação concluída. O acesso será liberado em alguns segundos.';
			} else {
				$error = 'Usuário ou senha inválidos.';
				syslog(LOG_AUTHPRIV | LOG_NOTICE, '[Kontrol-ID portal] Rejected login from ' . $client_ip . ' for ' .
					cleanup_invalid_username($login) . ' through ' . ($backend ?: 'no provider'));
			}
		}
		$db->close();
	}
} elseif ($_SERVER['REQUEST_METHOD'] === 'GET' && ($_SERVER['HTTPS'] ?? '') === 'on') {
	$network = kontrol_id_access_status($client_ip);
	$network_active = $network['required'] && $network['authorized'] &&
		(($_GET['mobile'] ?? '') !== '1' || ($network['session']['source'] ?? '') === 'portal');
	$confirmation = $_SESSION['network_confirmation'] ?? null;
	if (($_GET['confirm'] ?? '') === '1' && is_array($confirmation) &&
		($_SESSION['network_ip'] ?? '') === $client_ip) {
		// Use the same applied state as CAPPORT. A previous identity can still
		// be visible during the interval between the grant and enforcement.
		$network_active = $network_active && ($network['session']['source'] ?? '') === 'portal' &&
			$network['session']['username'] === $confirmation['username'] &&
			$network['session']['backend'] === $confirmation['backend'];
		$redirect = $confirmation['redirect'];
		if (!$network_active) {
			$network_pending = time() < $confirmation['deadline'];
			if (!$network_pending) {
				$error = 'O Kontrol-ID ainda não confirmou a liberação desta estação. Atualize a página para verificar novamente.';
			}
		}
	}
	if ($network_active) {
		$success = 'Esta estação tem uma sessão de rede ativa.';
	}
}

function kid_h($value) {
	return htmlspecialchars((string)$value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

function kid_safe_admin_html($value) {
	$value = trim((string)$value);
	if ($value === '') {
		return '';
	}
	$allowed = '<p><br><strong><b><em><i><u><ul><ol><li><small><code>';
	if (!preg_match('#</?(?:p|br|strong|b|em|i|u|ul|ol|li|small|code)\b#i', $value)) {
		return nl2br(kid_h($value));
	}
	$clean = strip_tags($value, $allowed);
	/* No attributes are required by the supported formatting vocabulary. This
	 * removes event handlers, style, URL-bearing attributes and malformed
	 * attribute payloads while preserving the small structural allowlist. */
	$clean = preg_replace('/<([a-z][a-z0-9]*)\b[^>]*>/i', '<$1>', $clean);
	return $clean;
}

$theme_id = $settings['login_template'] ?? 'kontrol_dark';
$theme_catalog = kontrol_id_login_template_catalog();
if (!isset($theme_catalog[$theme_id])) {
	$theme_id = 'kontrol_dark';
}
$base_css = @file_get_contents(KONTROL_ID_LOGIN_TEMPLATE_DIR . '/kontrol-id-login-base.css');
$theme_css = @file_get_contents(kontrol_id_login_template_path($theme_id));
$custom_message = ($theme_id === 'custom_message');
$admin_message = kid_safe_admin_html($settings['admin_contact'] ?? '');
$page_title = 'Portal de identificação';
$heading = $custom_message ? 'Comunicado<br>de acesso' : 'Identificação<br>necessária';
if ($network_active) {
	$page_title = 'Acesso liberado';
	$heading = 'Acesso<br>liberado';
} elseif ($network_pending) {
	$page_title = 'Validando acesso';
	$heading = 'Validando<br>acesso';
}
?>
<!doctype html>
<html lang="pt-BR" data-kontrol-id-login="<?=kid_h($theme_id)?>">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width,initial-scale=1">
	<meta name="color-scheme" content="light dark">
	<?php if ($network_pending): ?><meta http-equiv="refresh" content="1"><?php endif; ?>
	<title>Kontrol-ID | <?=$page_title?></title>
	<style>
<?=$base_css?>
<?=$theme_css?>
	</style>
</head>
<body>
	<div class="ambient" aria-hidden="true"><span></span><span></span></div>
	<main class="shell" aria-labelledby="login-title">
		<section class="visual">
			<div class="brand"><span class="brand-mark" aria-hidden="true"></span>Kontrol-ID <span>Secure Web Gateway</span></div>
			<div class="identity-icon" aria-hidden="true">
				<svg viewBox="0 0 96 96" fill="none" xmlns="http://www.w3.org/2000/svg">
					<path d="M48 8 79 20v24c0 21-12 36-31 44C29 80 17 65 17 44V20L48 8Z" stroke="currentColor" stroke-width="5" stroke-linejoin="round"/>
					<circle cx="48" cy="39" r="10" stroke="currentColor" stroke-width="5"/>
					<path d="M31 66c3-10 10-15 17-15s14 5 17 15" stroke="currentColor" stroke-width="5" stroke-linecap="round"/>
				</svg>
			</div>
			<p class="kicker"><?=$custom_message ? 'Mensagem da organização' : 'Identidade de rede'?></p>
			<h1 id="login-title"><?=$heading?></h1>
			<?php if ($network_pending): ?>
				<p class="lead">Você já se autenticou. Aguarde a liberação desta estação.</p>
			<?php elseif ($network_active): ?>
				<p class="lead">Você já pode usar a Internet neste Wi-Fi.</p>
			<?php elseif ($custom_message): ?>
				<div class="custom-copy"><?=$admin_message?></div>
			<?php else: ?>
				<p class="lead">Esta estação ainda não possui uma identidade válida. Autentique-se para liberar temporariamente o acesso à Internet.</p>
			<?php endif; ?>
			<div class="station"><span>Estação detectada</span><strong><?=kid_h($client_ip)?></strong></div>
		</section>

		<section class="form-panel">
			<header><p class="step">Acesso corporativo</p><h2><?=($network_active || $network_pending) ? 'Sessão de rede' : 'Acessar a Internet'?></h2><?php if (!$network_active && !$network_pending): ?><p>Use uma credencial autorizada do Kontrol ou do Active Directory.</p><?php endif; ?></header>
			<?php if ($error): ?><div class="notice error" role="alert"><?=kid_h($error)?></div><?php endif; ?>
			<?php if ($success): ?><div class="notice success" role="status"><?=kid_h($success)?></div><?php endif; ?>
			<?php if (!empty($_SESSION['network_token']) && ($_SESSION['network_ip'] ?? '') === $client_ip && ($network_active || ($_SERVER['REQUEST_METHOD'] === 'POST' && $success && !$logged_out))): ?>
				<form method="post"><input type="hidden" name="csrf" value="<?=kid_h($_SESSION['csrf'])?>">
					<button type="submit" name="logout" value="1">Encerrar sessão de rede</button></form>
			<?php endif; ?>
			<?php if ($network_pending): ?>
				<p class="ready" role="status">Aguardando confirmação do Kontrol-ID.</p>
				<a class="continue" href="?network=1&amp;confirm=1">Verificar agora</a>
			<?php elseif (!$success): ?>
				<form method="post" autocomplete="on">
					<input type="hidden" name="csrf" value="<?=kid_h($_SESSION['csrf'])?>">
					<input type="hidden" name="redirect" value="<?=kid_h($redirect)?>">
					<div class="field"><label for="username">Usuário</label><input id="username" name="username" required autofocus autocomplete="username" placeholder="domínio\\usuário ou usuário"></div>
					<div class="field"><label for="password">Senha</label><input id="password" name="password" type="password" required autocomplete="current-password" placeholder="Sua senha"></div>
					<button type="submit"><span>Entrar e liberar acesso</span><span aria-hidden="true">→</span></button>
				</form>
			<?php elseif ($logged_out): ?>
				<a class="continue" href="/kontrol_id_portal.php">Voltar ao portal</a>
			<?php elseif ($redirect): ?>
				<a class="continue" href="<?=kid_h($redirect)?>">Continuar para o endereço solicitado <span aria-hidden="true">→</span></a>
			<?php else: ?>
				<p class="ready">A identidade já foi associada. Feche esta página e tente acessar novamente.</p>
			<?php endif; ?>
			<?php if (!$network_active && !$network_pending && !$custom_message && $admin_message !== ''): ?><div class="help"><span aria-hidden="true">i</span><div class="admin-message"><?=$admin_message?></div></div><?php endif; ?>
			<footer>A autenticação é validada diretamente pelo appliance e não é armazenada nesta página.</footer>
		</section>
	</main>
</body>
</html>
