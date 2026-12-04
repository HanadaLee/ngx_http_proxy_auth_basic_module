#!/usr/bin/perl

# Tests for the proxy auth basic variable fallback build.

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

plan(skip_all => 'variable fallback build required')
	if $t->has_module('ngx_http_proxy_filter_module');

$t->plan(8);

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

        proxy_set_header Authorization $proxy_auth_basic_credentials;

        location = /basic {
            proxy_auth_basic on;
            proxy_auth_basic_username user;
            proxy_auth_basic_password pass;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /off {
            proxy_auth_basic off;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /bypass {
            proxy_auth_basic on;
            proxy_auth_basic_username user;
            proxy_auth_basic_password pass;
            proxy_auth_basic_bypass $arg_skip;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /conditional {
            when special {
                proxy_auth_basic on;
                proxy_auth_basic_username selected;
                proxy_auth_basic_password chosen;
            }

            proxy_auth_basic off;
            proxy_auth_basic_username fallback;
            proxy_auth_basic_password default;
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

is(auth_body('/basic'), basic('user', 'pass'),
	'credentials variable contains generated Basic authorization');
is(auth_body('/basic', 'Bearer client'), basic('user', 'pass'),
	'generated credentials override the client header');

is(auth_body('/off', 'Bearer client'), 'Bearer client',
	'disabled variable falls back to the client header');
is(auth_body('/off'), '',
	'disabled variable is absent without a client header');

is(auth_body('/bypass?skip=1', 'Bearer client'), 'Bearer client',
	'bypassed variable falls back to the client header');
is(auth_body('/bypass?skip=0', 'Bearer client'), basic('user', 'pass'),
	'false bypass predicate generates variable credentials');

SKIP: {
	skip 'requires ngx_expr_module', 2 unless $expr;
	is(auth_body('/conditional?mode=special'), basic('selected', 'chosen'),
		'matching condition generates selected variable credentials');
	is(auth_body('/conditional?mode=other', 'Bearer client'), 'Bearer client',
		'condition miss uses disabled variable fallback');
}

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
