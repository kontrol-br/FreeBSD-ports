#!/usr/local/bin/php -f
<?php
require_once('/usr/local/pkg/kontrol_id.inc');
try {
	kontrol_id_certificate_maintenance();
} catch (Throwable $error) {
	log_error('[Kontrol-ID] Certificate maintenance failed: '.$error->getMessage());
	exit(1);
}
