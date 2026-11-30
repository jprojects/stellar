<?php
declare(strict_types=1);
// Copia de afi-login/client/AfiLoginClient.php (no se edita aquí: se actualiza copiando la nueva versión)

/**
 * AFI Login · cliente para las aplicaciones (Cosmo, Neutron, Quasar, Nebula…). Un solo fichero, sin dependencias:
 * se copia tal cual en cada aplicación.
 *
 *   $afi = new AfiLoginClient([
 *       'issuer' => 'https://login.aficat.com',
 *       'client_id' => '…',
 *       'client_secret' => '…',
 *       'redirect_uri' => 'https://web.cat/admin/afi-callback.php',
 *   ]);
 *
 *   // Botón «Entrar con AFI» (necesita la sesión de PHP iniciada)
 *   header('Location: ' . $afi->loginUrl('/admin/'));
 *
 *   // En redirect_uri
 *   try {
 *       $user = $afi->callback($_GET);   // ['sub', 'name', 'username', 'email', 'type', 'role', 'return', 'id_token']
 *       // … iniciar la sesión propia de la aplicación con $user …
 *   } catch (AfiLoginException $e) {
 *       // $e->getMessage(): motivo (para el log); $e->code: 'access_denied', 'login_required', 'state'…
 *   }
 *
 *   // Salir también del login de AFI (opcional)
 *   header('Location: ' . $afi->logoutUrl('https://web.cat/admin/', $user['id_token']));
 *
 * El id_token llega directamente del servidor del login por HTTPS y autenticado con el secreto: se comprueban
 * iss, aud, exp y nonce sin verificar la firma (OpenID Connect Core 3.1.3.7, punto 6).
 */
final class AfiLoginClient
{
    public const VERSION = '0.1.1';
    private const SESSION = '_afi_login';
    private const MAX_PENDING = 5;
    private const PENDING_TTL = 900;

    private string $issuer;

    public function __construct(private readonly array $config)
    {
        foreach (['issuer', 'client_id', 'client_secret', 'redirect_uri'] as $k) {
            if (empty($config[$k]) || !is_string($config[$k])) {
                throw new AfiLoginException("AFI Login: falta '$k' en la configuración", 'config');
            }
        }
        $this->issuer = rtrim($config['issuer'], '/');
    }

    /**
     * URL para empezar el login. $return: adónde ir después (ruta de la propia aplicación, se devuelve en callback()).
     * $prompt: null | 'login' (pedir la contraseña aunque ya haya sesión) | 'none' (solo si ya hay sesión).
     */
    public function loginUrl(?string $return = null, ?string $prompt = null): string
    {
        $this->requireSession();
        $state = self::random(16);
        $nonce = self::random(16);
        $verifier = self::random(32);
        $pending = array_filter((array) ($_SESSION[self::SESSION] ?? []), static fn ($p) => is_array($p) && time() - (int) ($p['at'] ?? 0) < self::PENDING_TTL);
        $pending[$state] = ['nonce' => $nonce, 'verifier' => $verifier, 'return' => $return, 'at' => time()];
        $_SESSION[self::SESSION] = array_slice($pending, -self::MAX_PENDING, null, true);

        return $this->issuer . '/authorize?' . http_build_query(array_filter([
            'response_type' => 'code',
            'client_id' => $this->config['client_id'],
            'redirect_uri' => $this->config['redirect_uri'],
            'scope' => 'openid profile email',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => self::b64(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
            'prompt' => $prompt,
        ]), '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Procesa la vuelta del login ($_GET de redirect_uri).
     * @return array{sub: string, name: string, username: string, email: ?string, type: string, role: string, return: ?string, id_token: string, claims: array}
     * @throws AfiLoginException
     */
    public function callback(array $query): array
    {
        $this->requireSession();
        $state = is_string($query['state'] ?? null) ? $query['state'] : '';
        $pending = $_SESSION[self::SESSION][$state] ?? null;
        if ($state === '' || !is_array($pending) || time() - (int) $pending['at'] > self::PENDING_TTL) {
            throw new AfiLoginException('AFI Login: la vuelta no corresponde a ningún login empezado aquí (state)', 'state');
        }
        unset($_SESSION[self::SESSION][$state]);

        if (isset($query['iss']) && $query['iss'] !== $this->issuer) {
            throw new AfiLoginException('AFI Login: la respuesta viene de otro servidor (iss)', 'iss');
        }
        if (!empty($query['error'])) {
            $error = (string) $query['error'];
            throw new AfiLoginException('AFI Login: ' . $error . (isset($query['error_description']) ? ' (' . $query['error_description'] . ')' : ''), $error);
        }
        $code = is_string($query['code'] ?? null) ? $query['code'] : '';
        if ($code === '') {
            throw new AfiLoginException('AFI Login: falta el código', 'invalid_request');
        }

        $token = $this->post('/token', [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->config['redirect_uri'],
            'code_verifier' => $pending['verifier'],
        ]);
        $idToken = (string) ($token['id_token'] ?? '');
        $claims = self::payload($idToken);
        $now = time();
        $aud = $claims['aud'] ?? null;
        $leeway = 120;
        if (($claims['iss'] ?? null) !== $this->issuer
            || !(is_array($aud) ? in_array($this->config['client_id'], $aud, true) : $aud === $this->config['client_id'])
            || (int) ($claims['exp'] ?? 0) < $now - $leeway
            || (int) ($claims['iat'] ?? 0) > $now + $leeway
            || !hash_equals($pending['nonce'], (string) ($claims['nonce'] ?? ''))
            || empty($claims['sub'])) {
            throw new AfiLoginException('AFI Login: id_token no válido', 'invalid_token');
        }

        return [
            'sub' => (string) $claims['sub'],
            'name' => (string) ($claims['name'] ?? ''),
            'username' => (string) ($claims['preferred_username'] ?? ''),
            'email' => isset($claims['email']) ? (string) $claims['email'] : null,
            'type' => (string) ($claims['afi_type'] ?? ''),
            'role' => (string) ($claims['afi_role'] ?? ''),
            'return' => is_string($pending['return'] ?? null) ? $pending['return'] : null,
            'id_token' => $idToken,
            'claims' => $claims,
        ];
    }

    /** Salir también de la sesión de AFI Login y volver a $postLogout (tiene que estar registrada en el cliente). */
    public function logoutUrl(?string $postLogout = null, ?string $idToken = null): string
    {
        return $this->issuer . '/logout?' . http_build_query(array_filter([
            'client_id' => $this->config['client_id'],
            'post_logout_redirect_uri' => $postLogout,
            'id_token_hint' => $idToken,
        ]), '', '&', PHP_QUERY_RFC3986);
    }

    // ---------------------------------------------------------------- internos

    private function post(string $path, array $fields): array
    {
        $url = $this->issuer . $path;
        $body = http_build_query($fields, '', '&');
        $auth = 'Basic ' . base64_encode(rawurlencode($this->config['client_id']) . ':' . rawurlencode($this->config['client_secret']));
        $timeout = (int) ($this->config['timeout'] ?? 10);
        $headers = ['Authorization: ' . $auth, 'Content-Type: application/x-www-form-urlencoded', 'Accept: application/json', 'User-Agent: AfiLoginClient/' . self::VERSION];

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => $timeout,
                CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
            ]);
            $raw = curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $err = curl_error($ch);
            if ($raw === false) {
                throw new AfiLoginException('AFI Login: no responde (' . $err . ')', 'unreachable');
            }
        } else {
            $ctx = stream_context_create(['http' => ['method' => 'POST', 'header' => implode("\r\n", $headers), 'content' => $body, 'timeout' => $timeout, 'ignore_errors' => true, 'follow_location' => 0]]);
            $raw = @file_get_contents($url, false, $ctx);
            // PHP 8.5+: http_get_last_response_headers(); antes, la variable local $http_response_header (sin nombrarla: en 8.5 es obsoleta)
            $headers = function_exists('http_get_last_response_headers') ? (array) http_get_last_response_headers() : (array) (get_defined_vars()['http_response_header'] ?? []);
            $status = isset($headers[0]) && preg_match('~\s(\d{3})\s~', (string) $headers[0], $m) ? (int) $m[1] : 0;
            if ($raw === false) {
                throw new AfiLoginException('AFI Login: no responde', 'unreachable');
            }
        }
        $data = json_decode((string) $raw, true);
        if ($status !== 200 || !is_array($data)) {
            $error = is_array($data) ? (string) ($data['error'] ?? 'error') : 'bad_response';
            throw new AfiLoginException("AFI Login: $path respondió $status ($error" . (is_array($data) && isset($data['error_description']) ? ': ' . $data['error_description'] : '') . ')', $error);
        }
        return $data;
    }

    private static function payload(string $jwt): array
    {
        $parts = explode('.', $jwt);
        $json = count($parts) === 3 ? base64_decode(strtr($parts[1], '-_', '+/') . str_repeat('=', (4 - strlen($parts[1]) % 4) % 4), true) : false;
        $data = $json !== false ? json_decode($json, true) : null;
        if (!is_array($data)) {
            throw new AfiLoginException('AFI Login: id_token ilegible', 'invalid_token');
        }
        return $data;
    }

    private function requireSession(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new AfiLoginException('AFI Login: hace falta la sesión de PHP iniciada', 'session');
        }
    }

    private static function random(int $bytes): string
    {
        return self::b64(random_bytes($bytes));
    }

    private static function b64(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}

final class AfiLoginException extends \RuntimeException
{
    public function __construct(string $message, public readonly string $error = 'error')
    {
        parent::__construct($message);
    }
}
