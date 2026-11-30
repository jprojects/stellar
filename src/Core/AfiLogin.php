<?php
declare(strict_types=1);

namespace Quasar\Core;

/**
 * «Entrar con AFI»: el login único de AFI (AFI Login, OpenID Connect) junto al usuario y la contraseña de siempre.
 *
 * Solo entra quien ya tiene usuario aquí: la primera vez se vincula por el email (el de entrada en AFI y, si no, el
 * de contacto) y se guarda el identificador fijo de la cuenta (users.afi_sub); después se busca por él. No se crean
 * usuarios: los permisos, los grupos y el «activo» siguen siendo los de aquí. AFI Login ya ha comprobado que la
 * cuenta tiene acceso a esta instalación (si no, no vuelve).
 */
final class AfiLogin
{
    public function __construct(private readonly Database $db, private readonly array $config)
    {
    }

    /** Configurado: issuer, client_id, client_secret y redirect_uri (el fragmento que da Cosmo al activarlo). */
    public function enabled(): bool
    {
        foreach (['issuer', 'client_id', 'client_secret', 'redirect_uri'] as $k) {
            if (empty($this->config[$k]) || !is_string($this->config[$k])) {
                return false;
            }
        }
        return true;
    }

    public function client(): ?\AfiLoginClient
    {
        if (!$this->enabled()) {
            return null;
        }
        require_once QS_ROOT . '/src/Lib/AfiLoginClient.php';
        return new \AfiLoginClient([
            'issuer' => (string) $this->config['issuer'],
            'client_id' => (string) $this->config['client_id'],
            'client_secret' => (string) $this->config['client_secret'],
            'redirect_uri' => (string) $this->config['redirect_uri'],
            'timeout' => (int) ($this->config['timeout'] ?? 10),
        ]);
    }

    /** Solo deja entrar si se ha entrado en AFI con la verificación en dos pasos. */
    public function require2fa(): bool
    {
        return !empty($this->config['require_2fa']);
    }

    /** Adónde vuelve AFI Login después de salir de allí (tiene que estar registrada en el cliente; null = no vuelve). */
    public function postLogoutUri(): ?string
    {
        $uri = $this->config['post_logout_uri'] ?? null;
        return is_string($uri) && $uri !== '' ? $uri : null;
    }

    /**
     * Usuario de aquí para la cuenta de AFI que acaba de entrar, o null si no hay ninguno.
     * @param array{sub: string, username: string, email: ?string} $afi lo que devuelve AfiLoginClient::callback()
     */
    public function findUser(array $afi): ?array
    {
        $row = $this->db->fetch('SELECT * FROM users WHERE afi_sub = ?', [$afi['sub']]);
        if ($row !== null) {
            return $row;
        }
        if (array_key_exists('link_by_email', $this->config) && !$this->config['link_by_email']) {
            return null;
        }
        // Primera vez: por el email de entrada en AFI y, si no, por el de contacto. Solo un usuario con ese email y
        // sin vincular a otra cuenta (un email repetido no sirve, como en el login)
        foreach (array_unique(array_filter([$afi['username'], (string) $afi['email']])) as $email) {
            $rows = $this->db->fetchAll('SELECT * FROM users WHERE email = ? LIMIT 2', [$email]);
            if (count($rows) !== 1) {
                if (count($rows) > 1) {
                    Log::warning('AFI Login: el email {email} lo tienen varios usuarios; no se vincula', ['email' => $email]);
                }
                continue;
            }
            $row = $rows[0];
            if (!empty($row['afi_sub'])) {
                Log::warning('AFI Login: {username} ya está vinculado a otra cuenta de AFI', ['username' => $row['username']]);
                return null;
            }
            $this->db->update('users', ['afi_sub' => $afi['sub']], 'id', $row['id']);
            Log::info('AFI Login: {username} vinculado a la cuenta de AFI {email}', ['username' => $row['username'], 'email' => $afi['username']]);
            $row['afi_sub'] = $afi['sub'];
            return $row;
        }
        return null;
    }
}
