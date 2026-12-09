<?php
/* Sort before pagination. Only the column names declared by each page can
 * reach SQLite. The action column has no sort link. */
final class KontrolIdTable {
	private array $columns;
	private string $key;
	private string $dir;
	private array $params;
	private string $anchor;

	public function __construct(array $columns, array $query, array $params, string $default, string $anchor = '') {
		$this->columns = $columns;
		$key = $query['sort'] ?? null;
		$this->key = is_string($key) && isset($columns[$key]) ? $key : $default;
		$dir = $query['dir'] ?? null;
		$this->dir = in_array($dir, ['asc','desc'], true) ? $dir : $this->initialDirection($this->key);
		$this->params = $params;
		$this->anchor = $anchor;
	}

	private function initialDirection($key) {
		return in_array($key, ['enrolled_at','last_seen','created_at','expires_at','expires'], true) ? 'desc' : 'asc';
	}

	public function inputs() {
		return '<input type="hidden" name="sort" value="' . $this->key . '">' .
			'<input type="hidden" name="dir" value="' . $this->dir . '">';
	}

	public function pageUrl($page) {
		return $this->url(['sort'=>$this->key, 'dir'=>$this->dir, 'page'=>$page]);
	}

	private function url($params) {
		return htmlspecialchars('?' . http_build_query($this->params + $params) . $this->anchor, ENT_QUOTES);
	}

	public function headers() {
		$html = '';
		foreach ($this->columns as $key=>$label) {
			$active = $this->key === $key;
			$asc = $this->dir === 'asc';
			$next = $active ? ($asc ? 'desc' : 'asc') : $this->initialDirection($key);
			$icon = $active ? ($asc ? 'fa-sort-asc' : 'fa-sort-desc') : 'fa-sort text-muted';
			$aria = $active ? ' aria-sort="' . ($asc ? 'ascending' : 'descending') . '"' : '';
			$html .= '<th scope="col"' . $aria . '><a class="text-nowrap" href="' .
				$this->url(['sort'=>$key,'dir'=>$next]) . '">' . htmlspecialchars($label) .
				' <i class="fa ' . $icon . '" aria-hidden="true"></i></a></th>';
		}
		return $html;
	}

	private static function orderKey($key, $value) {
		if ($key === 'ip') {
			$packed = @inet_pton($value);
			return $packed === false ? '' : (strlen($packed) === 4 ? '4:' : '6:') . bin2hex($packed);
		}
		if (is_int($value)) { return $value; }
		return function_exists('mb_strtolower') ? mb_strtolower($value, 'UTF-8') : strtolower($value);
	}

	public function sortRows(array &$rows) {
		$keys = $ips = [];
		foreach ($rows as $row) {
			$keys[] = self::orderKey($this->key, $row[$this->key]);
			$ips[] = self::orderKey('ip', $row['ip']);
		}
		array_multisort($keys, $this->dir === 'desc' ? SORT_DESC : SORT_ASC,
			$this->key === 'ip' ? SORT_STRING : SORT_REGULAR, $ips, SORT_ASC, SORT_STRING, $rows);
	}

	public function stationOrder(SQLite3 $db) {
		$key = $this->key;
		$expr = $key;
		if (!in_array($key, ['enrolled_at','last_seen','cert_until','renew_requested'], true)) {
			$db->createCollation('kid_sort', static fn($a, $b) =>
				strcmp(self::orderKey($key, $a), self::orderKey($key, $b)));
			$expr .= ' COLLATE kid_sort';
		}
		return $expr . ($this->dir === 'desc' ? ' DESC' : ' ASC') . ',hostname,ip,cert_sha256';
	}
}
