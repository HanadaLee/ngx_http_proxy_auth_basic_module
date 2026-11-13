#!/usr/bin/perl

# Tests for ngx_http_proxy_auth_basic_module with proxy filter support.

###############################################################################

use warnings;
use strict;

use MIME::Base64 qw/ encode_base64 /;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use Test::Nginx qw/ :DEFAULT http_content /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite
	ngx_http_proxy_auth_basic_module/);

plan(skip_all => 'proxy filter build required')
	unless $t->has_module('ngx_http_proxy_filter_module');

$t->plan(14);

my $expr = $t->has_module('ngx_expr_module');
my $config = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8081;
        server_name  backend;

        location / {
            return 200 $http_authorization;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        expr special str_eq $arg_mode special;

        proxy_auth_basic on;
        proxy_auth_basic_username base;
        proxy_auth_basic_password secret;

        location = /basic {
            proxy_set_header Authorization "Bearer upstream";
            proxy_pass http://127.0.0.1:8081;
        }

        location = /variables {
            proxy_auth_basic_username $arg_user;
            proxy_auth_basic_password $arg_password;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /off {
            proxy_auth_basic off;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /bypass {
            proxy_auth_basic_bypass $arg_skip;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /conditional {
            when special {
                proxy_auth_basic_username selected;
                proxy_auth_basic_password chosen;
            }

            proxy_auth_basic_username fallback;
            proxy_auth_basic_password default;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /order {
            proxy_auth_basic_username first;
            proxy_auth_basic_password first-pass;

            when special {
                proxy_auth_basic_username second;
                proxy_auth_basic_password second-pass;
            }

            proxy_pass http://127.0.0.1:8081;
        }

        location = /conditional-enable {
            when special {
                proxy_auth_basic on;
            }

            proxy_auth_basic off;
            proxy_pass http://127.0.0.1:8081;
        }

        location /inherit/ {
            proxy_auth_basic_username inherited;

            location = /inherit/child {
                proxy_auth_basic_password child-pass;
                proxy_pass http://127.0.0.1:8081;
            }
        }

        location = /empty-user {
            proxy_auth_basic_username $arg_user;
            proxy_auth_basic_password pass;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /empty-password {
            proxy_auth_basic_username user;
            proxy_auth_basic_password $arg_password;
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

unless ($expr) {
	$config =~ s/^        expr [^;]+;\n//mg;
	$config =~ s/^            when \w+ \{\n.*?^            \}\n//msg;
}
$t->write_file_expand('nginx.conf', $config);
$t->run();

###############################################################################

is(auth_body('/basic'), basic('base', 'secret'),
	'static credentials replace an upstream Authorization header');
is(auth_body('/variables?user=alice&password=p%40ss'), basic('alice', 'p%40ss'),
	'username and password support complex values');

is(auth_body('/off', 'Bearer client'), 'Bearer client',
	'disabled generation preserves the client Authorization header');
is(auth_body('/off'), '', 'disabled generation leaves a missing header absent');

is(auth_body('/bypass?skip=1', 'Bearer client'), 'Bearer client',
	'bypass predicate preserves the existing header');
is(auth_body('/bypass?skip=0', 'Bearer client'), basic('base', 'secret'),
	'false bypass predicate generates credentials');

SKIP: {
	skip 'requires ngx_expr_module', 5 unless $expr;
	is(auth_body('/conditional?mode=special'), basic('selected', 'chosen'),
		'matching condition selects username and password');
	is(auth_body('/conditional?mode=other'), basic('fallback', 'default'),
		'condition miss selects unconditional credentials');
	is(auth_body('/order?mode=special'), basic('first', 'first-pass'),
		'first unconditional credentials win over a later condition');
	is(auth_body('/conditional-enable?mode=special'), basic('base', 'secret'),
		'matching condition enables inherited credentials');
	is(auth_body('/conditional-enable?mode=other', 'Bearer client'), 'Bearer client',
		'condition miss selects disabled fallback');
}

is(auth_body('/inherit/child'), basic('inherited', 'child-pass'),
	'username and password inherit independently');

like(auth_response('/empty-user'), qr/^HTTP\/1\.1 500 /,
	'empty username fails the request');
like(auth_response('/empty-password'), qr/^HTTP\/1\.1 500 /,
	'empty password fails the request');

###############################################################################

sub basic {
	my ($username, $password) = @_;

	return 'Basic ' . encode_base64("$username:$password", '');
}


sub auth_body {
	return http_content(auth_response(@_));
}


sub auth_response {
	my ($uri, $authorization) = @_;
	my $header = defined $authorization
		? "Authorization: $authorization\n" : '';

	return http(<<EOF);
GET $uri HTTP/1.1
Host: localhost
${header}Connection: close

EOF
}

###############################################################################
