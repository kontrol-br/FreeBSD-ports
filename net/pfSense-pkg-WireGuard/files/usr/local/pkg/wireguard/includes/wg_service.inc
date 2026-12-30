<?php
/*
 * wg_service.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2021 R. Christian McDonald (https://github.com/theonemcdonald)
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */


// pfSense includes
require_once('config.inc');
require_once('globals.inc');
require_once('gwlb.inc');
require_once('util.inc');
require_once('services.inc');
require_once('service-utils.inc');

// WireGuard includes
require_once('wireguard/includes/wg.inc');

global $wgg;

if (isset($argv[1])) {
	$ret_code = 0;

	ignore_user_abort(true);

	set_time_limit(0);

	pcntl_async_signals(true);

	if (!wg_is_cli()) {
		// Bail out if we aren't in the CLI...
		die("FATAL: This script can only be started through the CLI.\n");
	}

	if (PHP_BINARY != $wgg['php_wg']) {
		// Bail out if we aren't running under under the correct executable...
		die("FATAL: This script can only be executed by {$wgg['php_wg']}.\n");
	}

	// Should we serialize the return output?
	$serialize = (isset($argv[2]) && strtolower($argv[2]) == 'serialize');

	switch (strtolower($argv[1])) {
		case 'post-install':
			// Wait outside the package transaction, then read the committed settings.
			sleep(2);
			wg_globals();
			if (!is_platform_booting() && wg_is_service_enabled() &&
			    !empty(wg_get_enabled_tunnels()) && !wg_is_service_running()) {
				$ret_code = wg_service_cli_start(false);
				if ($ret_code !== 0) {
					syslog(LOG_WARNING, "WireGuard: service start after install failed");
				}
			}
			break;

		case 'boot-monitors':
			$ret_code = wg_restore_boot_monitors();
			break;

		case 'start':
			$ret_code = wg_service_cli_start($serialize);
			break;

		case 'stop':
			$ret_code = wg_service_cli_stop($serialize);
			break;

		case 'restart':
			$ret_code = wg_service_cli_restart($serialize);
			break;

		default:
			fwrite(STDOUT, "Usage: {$wgg['wg_daemon']} {START|STOP|RESTART} [SERIALIZE]");
			$ret_code = 1;
			break;
	}

	// We are done...
	exit($ret_code);
}

// This is a wrapper for safely calling from web frontend
function wg_service_fpm_restart() {
	global $wgg;

	$exec_output = $unserialize_output = $ret_output = array();

	// Invokes service restart with serialization flag so we can cleanly report back to the web frontend.
	exec("{$wgg['wg_daemon']} restart serialize", $exec_output, $ret_code);

	if ($unserialize_output = unserialize($exec_output[0])) {
		if (is_array($unserialize_output)) {
			$ret_output = $unserialize_output;
		}
	}

	// Consumers expect an array...
	return $ret_output;
}

function wg_service_cli_restart($serialize = true) {
	global $wgg;

	$ret_code = 0;

	if (wg_is_service_running()) {
		$ret_code = wg_service_cli_stop($serialize);

		if ($ret_code <> 0) {
			return $ret_code;
		}
	}

	$ret_code = wg_service_cli_start($serialize);

	return $ret_code;
}

// This is a wrapper for safely calling from web frontend
function wg_service_fpm_stop() {
	global $wgg;

	$exec_output = $unserialize_output = $ret_output = array();

	// Invokes service stop with serialization flag, so we can cleanly report back to the web frontend.
	exec("{$wgg['wg_daemon']} stop serialize", $exec_output, $ret_code);

	if ($unserialize_output = unserialize($exec_output[0])) {
		if (is_array($unserialize_output)) {
			$ret_output = $unserialize_output;
		}
	}

	// Consumers expect an array...
	return $ret_output;
}

// Only for calling service stop from the CLI
function wg_service_cli_stop($serialize = true) {
	global $wgg;

	$ret_code = 0;

	if (!wg_is_cli()) {
		$ret_code |= WG_ERROR_SVC_STOP;

		wg_service_parse_errors($ret_code, $serialize);

		// Terminate early...
		return $ret_code;
	}

	// Need to wait here for just a second...
	if (wg_is_service_running() && killbypid($wgg['pid_path'], 1) <> 0) {
		$ret_code |= WG_ERROR_SVC_STOP;
		wg_service_parse_errors($ret_code, $serialize);
	}

    // Disable any WireGuard gateways configured on the system.
    wg_gateways_set_enable(false);

    // Now we restart any additional services
    $ret_code |= wg_restart_extra_services();

	return $ret_code;
}

// This is a wrapper for safely calling from the web frontend
function wg_service_fpm_start() {
	global $wgg;

	$exec_output = $unserialize_output = $ret_output = array();

	// Invokes service start with serialization flag so we can cleanly report back to the web frontend
	exec("{$wgg['wg_daemon']} start serialize", $exec_output, $ret_code);

	// Catch unserialization results before returning
	if ($unserialize_output = unserialize($exec_output[0])) {
		if (is_array($unserialize_output)) {
			$ret_output = $unserialize_output;
		}
	}

	// Consumers expect an array...
	return $ret_output;
}

// Only for calling service start from the CLI
function wg_service_cli_start($serialize = true) {
	global $g, $wgg;

	$s = fn($x) => $x;

	// Set the process name
	cli_set_process_title('WireGuard service');

	$ret_code = 0;

	if (!wg_is_service_enabled()) {
		$ret_code |= WG_ERROR_SVC_DISABLED;

		wg_service_parse_errors($ret_code, $serialize);

		return $ret_code;
	}

	if (wg_is_service_running()) {
		$ret_code |= WG_ERROR_SVC_RUNNING;

		wg_service_parse_errors($ret_code, $serialize);

		return $ret_code;
	}

	if (!wg_is_cli()) {
		$ret_code |= WG_ERROR_SVC_START;

		wg_service_parse_errors($ret_code, $serialize);

		return $ret_code;
	}

	// Register the service environment and lock early to ensure singletons
	if (!wg_register_service_env(false)) {
		wg_service_parse_errors(WG_ERROR_SVC_RUNNING, $serialize);
		return WG_ERROR_SVC_RUNNING;
	}

	if (is_platform_booting()) {
		// Output during booting must be to STDERR for some reason
		fwrite(STDERR, gettext('Configuring WireGuard tunnels...'));

		// Supresses ifconfig spew
		mute_kernel_msgs();
	}

	// Get the tunnel interfaces to build
	$ifs_to_build = wg_get_configured_ifs();

	// Now build them...
	$sync_status = wg_tunnel_sync($ifs_to_build, false, false);

	if ($sync_status['ret_code'] <> 0 ) {
		$ret_code |= WG_ERROR_SVC_CREATE;
	}

	if (is_platform_booting()) {
		unmute_kernel_msgs();
		wg_deregister_service_env();

		if (!empty($ifs_to_build)) {
			$pidfile = g_get('varrun_path') . '/wg-boot-monitors.pid';
			$cmd = '/usr/sbin/daemon -f -p ' . escapeshellarg($pidfile) .
			    " {$wgg['wg_daemon']} boot-monitors";
			mwexec($cmd);
		}

		fwrite(STDERR, "{$s(gettext('done.'))}\n");

		return $ret_code;
	}

	// Now, the initial fork...
	$newpid = pcntl_fork();

	if ($newpid === -1) {
		$ret_code |= WG_ERROR_SVC_START;

		wg_destroy_tunnels();

		wg_service_parse_errors($ret_code, $serialize);

		return $ret_code;
	} elseif ($newpid) {
		wg_service_parse_errors($ret_code, $serialize);

		return $ret_code;
	}

	// Now become the session leader
	if (posix_setsid() < 0) {
		wg_destroy_tunnels();

		return 1;
	}

	// The session leader owns the daemon lock before starting helpers.
	if (!wg_register_service_env(false)) {
		return WG_ERROR_SVC_START;
	}

	// The second fork...
	$newpid = pcntl_fork();

	if ($newpid === -1) {
		wg_destroy_tunnels();

		return 1;
	} elseif ($newpid) {
		// Reap the child process below...
		$waited = pcntl_waitpid($newpid, $status);
		if ($waited !== $newpid || !pcntl_wifexited($status) ||
		    pcntl_wexitstatus($status) !== 0) {
			// Tunnel supervision must survive an ancillary service failure.
			syslog(LOG_WARNING, "WireGuard: extra service setup failed");
		}

		// Move on to the actual daemon
		wg_service_daemon();

		// We shouldn't be here...
		return 0;
	} else {
		// Drop only this child's copy. LOCK_UN would release the parent lock.
		global $h_lock;
		fclose($h_lock);
		$h_lock = null;

        // Now we can enable any WireGuard gateways
        wg_gateways_set_enable(true);

		// Now we restart any additional services
		$ret_code = wg_restart_extra_services();

		return $ret_code;
	}

	// We shouldn't be here...
	return 1;
}

// A simultaneous WAN reload can rebuild dpinger while a WG address is absent.
// Wait outside the boot path, then fill gaps without resetting unrelated peers.
function wg_restore_boot_monitors() {
	for ($i = 0; $i < 180; $i++) {
		clearstatcache();
		if (!is_platform_booting()) {
			break;
		}
		sleep(1);
	}
	if ($i === 180) {
		syslog(LOG_WARNING, "WireGuard: boot still active, skipping gateway check");
		return 1;
	}

	foreach ([2, 4, 8] as $delay) {
		sleep($delay);
		clearstatcache();
		wg_globals();
		if (!wg_is_service_enabled()) {
			return 0;
		}
		wg_restore_missing_monitors();
	}
	return 0;
}

function wg_restore_missing_monitors() {
	$tunnels = wg_get_configured_ifs();
	$running = running_dpinger_processes();
	$targets = [];
	foreach ($running as $proc) {
		if (isvalidpid($proc['pidfile'])) {
			$targets[] = $proc['targetip'];
		}
	}

	foreach (return_gateways_array() as $name => $gateway) {
		$if = $gateway['interface'];
		$target = $gateway['monitor'] ?? '';
		if (!in_array($if, $tunnels, true) || !isset($gateway['name']) ||
		    $gateway['name'] !== $name || isset($gateway['disabled']) ||
		    isset($gateway['monitor_disable']) || isset($gateway['inactive']) ||
		    isset($running[$name]) || !is_ipaddr($target) ||
		    in_array($target, $targets, true)) {
			continue;
		}

		if ($gateway['ipprotocol'] == 'inet' && is_ipaddrv4($target)) {
			$src = find_interface_ip($if, true);
			if (!is_ipaddrv4($src) || $src == '0.0.0.0') {
				continue;
			}
		} elseif ($gateway['ipprotocol'] == 'inet6' && is_ipaddrv6($target)) {
			if (is_linklocal($target)) {
				if (get_ll_scope($target) == '') {
					$gateway['monitor'] .= '%' . $if;
				}
				$src = find_interface_ipv6_ll($if, true);
			} else {
				$src = find_interface_ipv6($if, true);
			}
			if (!is_ipaddrv6($src) || $src == '::') {
				continue;
			}
		} else {
			continue;
		}

		$gateway['gwifip'] = $src;
		if (isset(running_dpinger_processes()[$name])) {
			continue;
		}
		if (start_dpinger($gateway) === 0) {
			$targets[] = $target;
			syslog(LOG_NOTICE, "WireGuard: started missing gateway monitor " . $name);
		} else {
			syslog(LOG_WARNING, "WireGuard: could not start gateway monitor " . $name);
		}
	}
}

// This is where we restart any extra services
function wg_restart_extra_services($force = false) {
	if (is_platform_booting() && !$force) {
		return false;
	}

	// dpinger
	setup_gateways_monitor();

	// unbound
	services_unbound_configure();

	// reconfigure static routes
	system_staticroutes_configure();

	// TODO: This is where we will add facilities for users to pick what services to restart

	// 0 means success
	return 0;
}

// Main WireGuard service loop
function wg_service_daemon() {
	global $wgg;

	$esa = fn($s) => escapeshellarg($s);

	// Re-register the service environment
	if (!wg_register_service_env(true)) {
		return;
	}

	// Now that we are properly daemonized, register the service signal handlers
	wg_register_daemon_sig_handler();

	// Attempt to load the kmod, required to run the service without any tunnels configured
	wg_kld_loadunload(true);

	// Now we resolve endpoint hostnames here...
	$last_update_time = wg_resolve_endpoints();

	// Main WireGuard service loop
	while (true) {
		// The whole point of this daemon...
		if (!is_module_loaded($wgg['kmod'])) {
			break;
		}

		// Check if we should reresolve hostnames
		if (wg_should_reresolve_endpoints($last_update_time)) {
			// Reresolve endpoint hostnames again
			$last_update_time = wg_resolve_endpoints();
		}

		// Wait a bit before trying again
		sleep(1);
	}

	// Execute SIGTERM handler to exit gracefully
	wg_daemon_sig_handler(SIGTERM);
}

function wg_deregister_service_env() {
	global $h_lock, $wgg;

	if (is_resource($h_lock)) {
		if (fstat($h_lock)['ino'] === @fileinode($wgg['pid_path'])) {
			unlink_if_exists($wgg['pid_path']);
		}
		fclose($h_lock);
		$h_lock = null;
	}
}

function wg_register_service_env($close_fdio = false) {
	global $h_lock, $wgg;

	if (!is_resource($h_lock)) {
		// Close on exec: dpinger and other commands must never keep this lock.
		$h_lock = @fopen($wgg['pid_path'], 'c+e');
		if (!$h_lock || !flock($h_lock, LOCK_EX | LOCK_NB)) {
			if (is_resource($h_lock)) {
				fclose($h_lock);
			}
			$h_lock = null;
			return false;
		}
	}
	$pid = (string)getmypid();
	if (!ftruncate($h_lock, 0) || !rewind($h_lock) ||
	    fwrite($h_lock, $pid) !== strlen($pid) || !fflush($h_lock)) {
		wg_deregister_service_env();
		return false;
	}
	if ($close_fdio) {
		fclose(STDIN);
		fclose(STDOUT);
		fclose(STDERR);
	}
	return true;
}

function wg_register_daemon_sig_handler() {
	pcntl_signal(SIGTERM, 'wg_daemon_sig_handler');
}

function wg_daemon_sig_handler($signo) {
	switch ($signo) {
		case SIGTERM:
			// Teardown any tunnels and unload the module
			wg_destroy_tunnels();

			// Cleanup the service environment
			wg_deregister_service_env();

			// We are done...
			exit(0);
			break;

		default:
			break;
	}
}

function wg_service_parse_errors($ret_code, $serialize_output = true, $extras = null) {
	global $wgg;

	$errors = array();

	// Collect any errors
	foreach ($wgg['error_flags']['service'] as $error_mask => $error_text) {
		if (($ret_code & $error_mask) > 0) {
			$errors[$error_mask] = $error_text;

			if (!$serialize_output) {
				// Send each error to STDERR as it is found
				fwrite(STDERR, "{$error_text}\n");
			}
		}
	}

	if ($serialize_output) {
		$res = array('ret_code' => $ret_code, 'errors' => $errors);

		$res = is_array($extras) ? array_merge($res, $extras) : $res;

		$res_serialized = serialize($res);

		fwrite(STDOUT, "{$res_serialized}\n");
	}

	return;
}

// Check if we are in CLI or not
function wg_is_cli() {
	return (PHP_SAPI === 'cli');
}

// Checks if the service is running
function wg_is_service_running() {
	global $wgg, $h_lock;

	// A lock alone can belong to an unrelated descendant of an old start.
	$pid = trim((string)@file_get_contents($wgg['pid_path']));
	if (!ctype_digit($pid) || (int)$pid <= 1 || !posix_kill((int)$pid, 0)) {
		return false;
	}
	if (is_resource($h_lock) && (int)$pid === getmypid()) {
		return true;
	}
	$comm = trim((string)exec('/bin/ps -p ' . (int)$pid . ' -o comm='));
	return $comm === basename($wgg['php_wg']);
}

?>
