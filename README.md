# ngx_http_proxy_auth_basic_module

## Name

`ngx_http_proxy_auth_basic_module` generates HTTP Basic authentication for
proxied requests.

When nginx is built with `NGX_HTTP_PROXY_FILTER`, the module writes the
upstream `Authorization` header directly. Otherwise, it exposes
`$proxy_auth_basic_credentials` for use with `proxy_set_header`.

## Status

This nginx module is experimental.

## Synopsis

```nginx
http {
    server {
        listen 80;

        location / {
            proxy_auth_basic on;
            proxy_auth_basic_username $arg_user;
            proxy_auth_basic_password $arg_password;

            # Optional: skip generation when any predicate is non-empty
            # and not equal to "0".
            proxy_auth_basic_bypass $http_authorization;

            # Use this line only when built without NGX_HTTP_PROXY_FILTER.
            proxy_set_header Authorization $proxy_auth_basic_credentials;

            proxy_pass http://backend;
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

To let the module write upstream proxy headers directly, also build with
`ngx_http_proxy_filter_module` before this module. In that build mode,
`$proxy_auth_basic_credentials` is not registered and no `proxy_set_header`
line is needed.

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

Use it with:

```nginx
proxy_set_header Authorization $proxy_auth_basic_credentials;
```

If no generated value is available, the variable falls back to the incoming
request `Authorization` header when present.

## Behavior

When `NGX_HTTP_PROXY_FILTER` is enabled, generated credentials overwrite
existing upstream `Authorization` headers in the proxy request header list.
Duplicate matching upstream headers are removed.

When `proxy_auth_basic_bypass` matches, the module leaves headers unchanged.

## Author

Hanada <im@hanada.info>

## License

This module is licensed under the BSD 2-Clause License.
