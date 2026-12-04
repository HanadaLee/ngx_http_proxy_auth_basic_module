# ngx_http_proxy_auth_basic_module

## Name

`ngx_http_proxy_auth_basic_module` generates HTTP Basic authentication for
proxied requests.

With the corresponding request filter built in, the module sets the upstream `Authorization` header for `proxy_pass` and `grpc_pass`. It does not modify the incoming request headers.

## Status

This nginx module is experimental.

## Synopsis

```nginx
http {
    server {
        listen 80;

        proxy_auth_basic on;
        proxy_auth_basic_username service;
        proxy_auth_basic_password example-password;
        proxy_auth_basic_bypass $http_authorization;

        location / {
            proxy_pass http://backend;
        }

        location /example.Service/ {
            grpc_pass grpc://grpc_backend;
        }
    }
}
```

## Installation


This module must be built statically with `--add-module`.
Configure nginx with this module:

```sh
./configure --add-module=/path/to/ngx_http_proxy_auth_basic_module
```

For direct header injection, apply the nginx patch supplied by `ngx_http_proxy_filter_module` (HTTP proxy) or `ngx_http_grpc_filter_module` (gRPC), and add that filter before this module. The two filters can be built independently or together.

## Directives

### `proxy_auth_basic`

**Syntax:** `proxy_auth_basic on | off;`

**Default:** `off`

**Context:** `http`, `server`, `location`, `when`

Enables or disables Basic authentication generation.

### `proxy_auth_basic_bypass`

**Syntax:** `proxy_auth_basic_bypass predicate ...;`

**Default:** `-`

**Context:** `http`, `server`, `location`

Skips authentication generation when at least one predicate value evaluates to
a non-empty value other than `0`.

### `proxy_auth_basic_username`

**Syntax:** `proxy_auth_basic_username value;`

**Default:** `-`

**Context:** `http`, `server`, `location`, `when`

Sets the Basic authentication username. The value is a complex value and can
contain nginx variables.

### `proxy_auth_basic_password`

**Syntax:** `proxy_auth_basic_password value;`

**Default:** `-`

**Context:** `http`, `server`, `location`, `when`

Sets the Basic authentication password. The value is a complex value and can
contain nginx variables.

## Variables

Variables are registered only when the module is built without
`NGX_HTTP_PROXY_FILTER`.

### `$proxy_auth_basic_credentials`

Returns the full `Authorization` header value:

```text
Basic <base64(username:password)>
```

For HTTP proxying without `ngx_http_proxy_filter_module`, use `proxy_set_header Authorization $proxy_auth_basic_credentials;`. If neither filter is built, `grpc_pass` can use `grpc_set_header Authorization $proxy_auth_basic_credentials;`.

If no generated value is available, the variable falls back to the incoming
request `Authorization` header when present.

## Behavior

For either request filter, generated credentials replace all existing upstream `Authorization` headers with one header.

When `proxy_auth_basic_bypass` matches, the module leaves headers unchanged.

## Author

Hanada <im@hanada.info>

## License

This module is licensed under the BSD 2-Clause License.
