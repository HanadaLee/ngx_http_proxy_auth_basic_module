#!/usr/bin/perl

# Tests for Basic credentials on outgoing grpc_pass requests.

###############################################################################

use warnings;
use strict;

use Digest::SHA qw/ sha1 /;
use MIME::Base64 qw/ encode_base64 /;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use Test::Nginx qw/ :DEFAULT http_content /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http grpc http_v2 rewrite auth_basic
	ngx_http_grpc_filter_module ngx_http_proxy_auth_basic_module/)->plan(8);

$t->write_file('users', 'service:{SHA}' . encode_base64(sha1('test-pass'), '') . "\n");
$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events { }

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;
        proxy_auth_basic on;
        proxy_auth_basic_username service;
        proxy_auth_basic_password test-pass;

        location / {
            grpc_pass grpc://127.0.0.1:8081;
        }

        location = /replace {
            grpc_set_header authorization first;
            grpc_set_header Authorization second;
            grpc_pass grpc://127.0.0.1:8081;
        }

        location = /off {
            proxy_auth_basic off;
            grpc_pass grpc://127.0.0.1:8081;
        }

        location = /bypass {
            proxy_auth_basic_bypass $arg_skip;
            grpc_pass grpc://127.0.0.1:8081;
        }

        location = /verify {
            proxy_auth_basic_password $arg_pw;
            grpc_pass grpc://127.0.0.1:8081;
        }
    }

    server {
        listen 127.0.0.1:8081;
        http2 on;

        location / {
            return 200 "$server_protocol|$http_authorization";
        }

        location = /verify {
            auth_basic test;
            auth_basic_user_file %%TESTDIR%%/users;
            try_files /nonexistent =204;
        }
    }
}

EOF

$t->run();

###############################################################################

my $expected = 'HTTP/2.0|Basic ' . encode_base64('service:test-pass', '');
is(http_content(grpc('/')), $expected, 'injects Basic credentials on the HTTP/2 hop');
is(http_content(grpc('/replace', 'Bearer client')), $expected,
	'replaces duplicate configured Authorization headers with a single value');
is(http_content(grpc('/off', 'Bearer client')), 'HTTP/2.0|Bearer client',
	'disabled generation preserves client authorization');
is(http_content(grpc('/off')), 'HTTP/2.0|', 'disabled generation adds no header');
is(http_content(grpc('/bypass?skip=1', 'Bearer client')), 'HTTP/2.0|Bearer client',
	'bypass preserves client authorization');
is(http_content(grpc('/bypass?skip=0', 'Bearer client')), $expected,
	'false bypass replaces client authorization');
like(grpc('/verify?pw=test-pass'), qr/^HTTP\/1\.[01] 204 /,
	'upstream Basic authentication accepts the generated credentials');
like(grpc('/verify?pw=incorrect'), qr/^HTTP\/1\.[01] 401 /,
	'upstream Basic authentication rejects the wrong password');

###############################################################################

sub grpc {
	my ($uri, $authorization) = @_;
	my $header = defined $authorization ? "Authorization: $authorization\r\n" : '';

	return http("POST $uri HTTP/1.0\r\nHost: localhost\r\n"
		. "Content-Type: application/grpc\r\nContent-Length: 5\r\n"
		. "$header\r\n" . ("\0" x 5));
}

###############################################################################
