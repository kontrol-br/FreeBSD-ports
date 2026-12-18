<?php
/*
 * status_monitoring.inc
 *
 * part of pfSense (https://www.pfsense.org)
 * Copyright (c) 2008-2026 Rubicon Communications, LLC (Netgate)
 * All rights reserved.
 *
 * originally part of m0n0wall (http://m0n0.ch/wall)
 * Copyright (C) 2003-2004 Manuel Kasper <mk@neon1.net>.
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

global $databases, $system, $packets, $quality, $traffic, $captiveportal, $ntpd, $queues, $queuedrops, $dhcpd, $vpnusers, $wireless, $cellular;

$system = $packets = $quality = $traffic = $captiveportal = $ntpd = $queues = $queuedrops = $dhcpd = $vpnusers = $wireless = $cellular = [];

global $rrd_time_periods;
$rrd_time_periods = [
	'-4y' => '4 Years',
	'-1y' => '1 Year',
	'-3m' => '3 Months',
	'-1m' => '1 Month',
	'-1w' => '1 Week',
	'-2d' => '2 Days',
	'-1d' => '1 Day',
	'-8h' => '8 Hours',
	'-1h' => '1 Hour',
	'custom' => 'Custom'
];

global $rrd_resolutions;
$rrd_resolutions = [
	'86400' => '1 Day',
	'3600' => '1 Hour',
	'300' => '5 Minutes',
	'60' => '1 Minute',
	'highest' => 'Highest Available'
];

global $rrd_graph_types;
$rrd_graph_types = [
	'area' => 'Area',
	'bar' => 'Bar',
	'line' => 'Line'
];

global $rrd_inverts;
$rrd_inverts = [
	'true' => 'On',
	'false' => 'Off'
];

global $rrd_refresh_intervals;
$rrd_refresh_intervals = [
	'0' => 'Never',
	'60000' => '1 Minute',
	'300000' => '5 Minutes',
	'600000' => '10 Minutes'
];

function print_rrd_select($name, $values, $selected = false, $disabled = [], $skip = [], $tooltip = "") {
	$tt = "";
	if (!empty($tooltip)) {
		$tt = ' data-toggle="tooltip" data-trigger="hover" data-placement="top" title="' . $tooltip . '"';
	}
	echo "<select class=\"form-control\" id=\"{$name}\" name=\"{$name}\"{$tt}>\n";
	foreach ($values as $key => $val) {
		$sel = ($key === $selected) ? " selected" : "";
		$dis = (in_array($key, $disabled)) ? " disabled" : "";
		echo "\t<option value=\"{$key}\"{$sel}{$dis}>{$val}</option>\n";
	}
	echo "</select>";
}

/* Check if an RRD file exists */
function monitoring_rrd_check($name) {
	global $rrd_location;
	if (file_exists($rrd_location . basename($name))) {
		return true;
	}
	return false;
}

function get_rrd_databases() {
	global $system, $packets, $quality, $traffic, $captiveportal, $ntpd, $queues, $queuedrops, $dhcpd, $vpnusers, $wireless, $cellular;
	//grab rrd filenames
	$home = getcwd();
	$rrddbpath = "/var/db/rrd/";
	chdir($rrddbpath);
	$databases = glob("*.rrd");
	chdir($home);

	//populate arrays for dropdowns based on rrd filenames
	foreach ($databases as $db) {

		$db_name = substr($db, 0, -4);
		$db_arr = explode("-", $db_name);

		if ($db_arr[0] === "system") {
			switch($db_arr[1]) {
				case "states":
					$system[$db_name] = "States";
					break;
				case "memory":
					$system[$db_name] = "Memory";
					break;
				case "processor":
					$system[$db_name] = "Processor";
					break;
				case "mbuf":
					$system[$db_name] = "Mbuf Clusters";
					break;
				case "sensors":
					$system[$db_name] = "Thermal Sensors";
					break;
				default:
					$system[$db_name] = $db_arr[1];
					break;
			}
		}

		if ($db_arr[1] === "traffic") {
			$friendly = convert_friendly_interface_to_friendly_descr($db_arr[0]);
			if (empty($friendly)) {
				if (substr($db_arr[0], 0, 5) === "ovpns") {
					foreach (config_get_path('openvpn/openvpn-server', []) as $setting) {
						if (empty($setting)) {
							continue;
						}
						if ($setting['vpnid'] === substr($db_arr[0],5)) {
							$friendly = "OpenVPN Server: " . htmlspecialchars($setting['description']);
						}
					}
					if (empty($friendly)) {
						$friendly = "OpenVPN Server: " . $db_arr[0];
					}
				} else {
					$friendly = $db_arr[0];
				}
			}
			$traffic[$db_name] = $friendly;
		}

		if ($db_arr[1] === "packets") {
			$friendly = convert_friendly_interface_to_friendly_descr($db_arr[0]);
			if (empty($friendly)) {
				if (substr($db_arr[0], 0, 5) === "ovpns") {
					foreach (config_get_path('openvpn/openvpn-server', []) as $setting) {
						if (empty($setting)) {
							continue;
						}
						if ($setting['vpnid'] === substr($db_arr[0],5)) {
							$friendly = "OpenVPN Server: " . htmlspecialchars($setting['description']);
						}
					}
					if (empty($friendly)) {
						$friendly = "OpenVPN Server: " . $db_arr[0];
					}
				} else {
					$friendly = $db_arr[0];
				}
			}
			$packets[$db_name] = $friendly;
		}

		if ($db_arr[1] === "quality") {
			$quality[$db_name] = $db_arr[0];
		}

		if ($db_arr[1] === "wireless") {
			$wireless[$db_name] = convert_friendly_interface_to_friendly_descr($db_arr[0]);
		}

		if ($db_arr[1] === "cellular") {
			$cellular[$db_name] = convert_friendly_interface_to_friendly_descr($db_arr[0]);
		}

		if ($db_arr[1] === "queues") {
			$queues[$db_name] = convert_friendly_interface_to_friendly_descr($db_arr[0]);
		}

		if ($db_arr[1] === "queuedrops") {
			$queuedrops[$db_name] = convert_friendly_interface_to_friendly_descr($db_arr[0]);
		}

		if ($db_arr[0] === "captiveportal") {
			$captiveportal[$db_name] = $db_arr[1] . "-" . $db_arr[2]; //TODO make $db_arr[2] pretty
		}

		if ($db_arr[0] === "ntpd") {
			$ntpd[$db_name] = "NTP";
		}

		if ($db_arr[1] === "dhcpd") {
			$dhcpd[$db_name] = convert_friendly_interface_to_friendly_descr($db_arr[0]);
		}

		if ($db_arr[1] === "vpnusers") {
			$friendly = convert_friendly_interface_to_friendly_descr($db_arr[0]);
			if (empty($friendly)) {
				if (substr($db_arr[0], 0, 5) === "ovpns") {
					foreach (config_get_path('openvpn/openvpn-server', []) as $setting) {
						if (empty($setting)) {
							continue;
						}
						if ($setting['vpnid'] === substr($db_arr[0],5)) {
							$friendly = "OpenVPN Server: " . htmlspecialchars($setting['description']);
						}
					}
					if (empty($friendly)) {
						$friendly = "OpenVPN Server: " . $db_arr[0];
					}
				} else {
					$friendly = $db_arr[0];
				}
			}
			$vpnusers[$db_name] = $friendly;
		}
	}
}

function is_valid_rrd($name) {
	global $system, $packets, $quality, $traffic, $captiveportal, $ntpd, $queues, $queuedrops, $dhcpd, $vpnusers, $wireless, $cellular;
	/* If system graphs are empty they haven't been processed yet, so get the databases. */
	if (empty($system)) {
		get_rrd_databases();
	}
	$rrd_categories = [$system, $packets, $quality, $traffic, $captiveportal, $ntpd, $queues, $queuedrops, $dhcpd, $vpnusers, $wireless, $cellular];
	foreach ($rrd_categories as $cat) {
		if (array_key_exists($name, $cat)) {
			return true;
		}
	}
	return false;
}

function is_valid_rrd_date($datestr) {
    $dobj = DateTime::createFromFormat('d/m/Y', $datestr);
    return ($dobj && ($dobj->format($format) == $datestr));
}

function validate_rrd_options($options) {
	global $rrd_time_periods, $rrd_resolutions, $rrd_graph_types, $rrd_inverts, $rrd_refresh_intervals;

	$input_errors = [];

	if (!empty($options['graph-left']) &&
	    !is_valid_rrd($options['graph-left'])) {
		$input_errors[] = gettext("Invalid Left Axis Graph");
	}

	if (!empty($options['graph-right']) &&
	    !is_valid_rrd($options['graph-right'])) {
		$input_errors[] = gettext("Invalid Right Axis Graph");
	}

	if (!array_key_exists($options['time-period'], $rrd_time_periods)) {
		$input_errors[] = gettext("Invalid Time Period");
	}

	if ((($options['time-period'] == "custom") &&
	    ($options['resolution'] != "highest")) ||
	    (!array_key_exists($options['resolution'], $rrd_resolutions))) {
		$input_errors[] = gettext("Invalid Resolution");
	}

	if (($options['time-period'] == "custom") &&
	    empty($options['start-date'])) {
		$input_errors[] = gettext("Missing Start Date for Custom Time Period");
	}

	if (!empty($options['start-date']) &&
	    !is_valid_rrd_date($options['start-date'])) {
		$input_errors[] = gettext("Invalid Start Date");
	}

	// $options['end-date']
	if (($options['time-period'] == "custom") &&
	    empty($options['end-date'])) {
		$input_errors[] = gettext("Missing End Date for Custom Time Period");
	}

	if (!empty($options['end-date']) &&
	    !is_valid_rrd_date($options['end-date'])) {
		$input_errors[] = gettext("Invalid End Date");
	}

	if (!empty($options['start-time']) &&
	    (!is_numericint($options['start-time']) ||
	    ($options['start-time'] < 0) ||
	    ($options['start-time'] > 23))) {
		$input_errors[] = gettext("Invalid Start Time");
	}

	if (!empty($options['end-time']) &&
	    (!is_numericint($options['end-time']) ||
	    ($options['end-time'] < 0) ||
	    ($options['end-time'] > 23))) {
		$input_errors[] = gettext("Invalid End Time");
	}

	if (!array_key_exists($options['graph-type'], $rrd_graph_types)) {
		$input_errors[] = gettext("Invalid Graph Type");
	}

	if (!array_key_exists($options['invert'], $rrd_inverts)) {
		$input_errors[] = gettext("Invalid Invert Value");
	}

	if (!array_key_exists($options['refresh-interval'], $rrd_refresh_intervals)) {
		$input_errors[] = gettext("Invalid Refresh Interval");
	}

	return $input_errors;
}

function make_rrd_query($options) {
	if (!empty(validate_rrd_options($options))) {
		return false;
	}
	$data = [
		'left' => $options['graph-left'],
		'right' => $options['graph-right'],
		'timePeriod' => $options['time-period'],
		'resolution' => $options['resolution'],
		'startDate' => $options['start-date'],
		'endDate' => $options['end-date'],
		'startTime' => $options['start-time'],
		'endTime' => $options['end-time'],
		'graphtype' => $options['graph-type'],
		'invert' => $options['invert'],
		'refresh-interval' => $options['refresh-interval']
	];
	return http_build_query($data);
}

function create_rrd_options($dropdown) {
	echo 'var newOptions = ' . json_encode($dropdown) . ';' . "\n";
}

function create_rrd_slug($string) {
	//Make alphanumeric (removes all other characters)
	$string = preg_replace("/[^a-zA-Z0-9_\s-]/", "", $string);
	//Clean up multiple dashes or whitespaces
	$string = preg_replace("/[\s-]+/", " ", $string);
	//Convert whitespaces and underscore to dash
	$string = preg_replace("/[\s_]/", "-", $string);

	return $string;
}
