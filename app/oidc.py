"""Keycloak OpenID Connect authorization code flow with PKCE."""
import base64
import hashlib
import os
import secrets
from urllib.parse import urlencode
import requests
import jwt
from jwt import PyJWKClient


def configured():
    return all(os.getenv(name) for name in ('OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_REDIRECT_URI'))


def settings():
    if not configured():
        raise RuntimeError('Set OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_REDIRECT_URI')
    issuer = os.environ['OIDC_ISSUER'].rstrip('/')
    if not issuer.startswith(('https://', 'http://')):
        raise ValueError('OIDC_ISSUER must be an HTTP(S) URL')
    data = requests.get(issuer + '/.well-known/openid-configuration', timeout=7).json()
    if data.get('issuer') != issuer:
        raise ValueError('OIDC issuer mismatch')
    for key in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
        if not data.get(key):
            raise ValueError('Incomplete OIDC discovery document')
    return data


def begin_login():
    metadata = settings()
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    query = urlencode({
        'response_type': 'code', 'client_id': os.environ['OIDC_CLIENT_ID'],
        'redirect_uri': os.environ['OIDC_REDIRECT_URI'], 'scope': 'openid',
        'state': state, 'nonce': nonce, 'code_challenge': challenge,
        'code_challenge_method': 'S256',
    })
    return state, nonce, verifier, metadata['authorization_endpoint'] + '?' + query


def finish_login(code, verifier, nonce):
    metadata = settings()
    payload = {
        'grant_type': 'authorization_code', 'code': code,
        'redirect_uri': os.environ['OIDC_REDIRECT_URI'],
        'client_id': os.environ['OIDC_CLIENT_ID'], 'code_verifier': verifier,
    }
    if os.getenv('OIDC_CLIENT_SECRET'):
        payload['client_secret'] = os.environ['OIDC_CLIENT_SECRET']
    response = requests.post(metadata['token_endpoint'], data=payload, timeout=7)
    response.raise_for_status()
    token = response.json()['id_token']
    signing_key = PyJWKClient(metadata['jwks_uri'], timeout=7).get_signing_key_from_jwt(token).key
    claims = jwt.decode(token, signing_key, algorithms=['RS256'], audience=os.environ['OIDC_CLIENT_ID'], issuer=os.environ['OIDC_ISSUER'].rstrip('/'), options={'require':['exp','iat','iss','sub','aud']})
    if claims.get('nonce') != nonce:
        raise ValueError('OIDC nonce mismatch')
    role = os.getenv('OIDC_ADMIN_ROLE')
    if role:
        realm_roles = claims.get('realm_access', {}).get('roles', [])
        client_roles = claims.get('resource_access', {}).get(os.environ['OIDC_CLIENT_ID'], {}).get('roles', [])
        if role not in realm_roles and role not in client_roles:
            raise PermissionError('Required Keycloak role missing from ID token')
    return claims, token
