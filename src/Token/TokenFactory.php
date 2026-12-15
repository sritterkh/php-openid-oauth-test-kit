<?php

declare(strict_types=1);

namespace Sritterkh\OAuthTestKit\Token;

use DateTimeImmutable;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;

/**
 * Issues signed (and optionally encrypted) JWTs, e.g. ID tokens, with keys generated per instance.
 */
final class TokenFactory
{
    private readonly WebTokenJoseProvider $jose;

    /** @var array<string, Jwk> */
    private array $keys = [];

    public function __construct()
    {
        $this->jose = new WebTokenJoseProvider();
    }

    /**
     * The signing key for an algorithm, generated on first use with the key ID "<alg>-key".
     */
    public function key(SignatureAlgorithm $algorithm): Jwk
    {
        return $this->keys[$algorithm->value] ??= $this->jose->keyGenerator()->generateSigningKey($algorithm, $algorithm->value . '-key');
    }

    /**
     * The public keys of all asymmetric algorithms used so far (plus RS256 and ES256), as published at "jwks_uri".
     */
    public function publicKeys(): JwkSet
    {
        $this->key(SignatureAlgorithm::RS256);
        $this->key(SignatureAlgorithm::ES256);

        return new JwkSet(...array_values($this->keys))->toPublic();
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    public function sign(array $claims, SignatureAlgorithm $algorithm = SignatureAlgorithm::ES256, array $header = ['typ' => 'JWT'], ?Jwk $key = null): string
    {
        return $this->jose->signer()->sign(
            json_encode($claims, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES),
            $key ?? $this->key($algorithm),
            $algorithm,
            $header,
        );
    }

    /**
     * Signs with HMAC using a client secret (OpenID Connect Core 1.0, section 10.1).
     *
     * @param array<string, mixed> $claims
     */
    public function signWithSecret(array $claims, string $secret, SignatureAlgorithm $algorithm = SignatureAlgorithm::HS256): string
    {
        return $this->sign($claims, $algorithm, ['typ' => 'JWT'], Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode($secret)]));
    }

    public function encrypt(string $jwt, Jwk $recipientKey, KeyEncryptionAlgorithm $algorithm = KeyEncryptionAlgorithm::RsaOaep256, ContentEncryptionAlgorithm $contentAlgorithm = ContentEncryptionAlgorithm::A256Gcm): string
    {
        return $this->jose->encrypter()->encrypt($jwt, $recipientKey, $algorithm, $contentAlgorithm, ['cty' => 'JWT']);
    }

    /**
     * Standard ID token claims, to be overridden per test.
     *
     * @param array<string, mixed> $overrides null values remove a claim
     *
     * @return array<string, mixed>
     */
    public static function idTokenClaims(string $issuer, string $clientId, DateTimeImmutable $now, array $overrides = []): array
    {
        $claims = $overrides + [
            'iss' => $issuer,
            'sub' => 'user-123',
            'aud' => $clientId,
            'exp' => $now->getTimestamp() + 300,
            'iat' => $now->getTimestamp(),
            'auth_time' => $now->getTimestamp() - 10,
        ];

        return array_filter($claims, static fn(mixed $value): bool => $value !== null);
    }

    /**
     * The "at_hash" of an access token for an algorithm (OpenID Connect Core 1.0, section 3.1.3.6).
     */
    public static function accessTokenHash(string $accessToken, SignatureAlgorithm $algorithm = SignatureAlgorithm::ES256): string
    {
        $hash = hash($algorithm->hashAlgorithm(), $accessToken, true);

        return Base64Url::encode(substr($hash, 0, intdiv(\strlen($hash), 2)));
    }
}
