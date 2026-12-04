
/*
 * Copyright (C) Hanada
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#if (NGX_EXPR)
#include <ngx_http_expr_module.h>
#endif
#if (NGX_HTTP_PROXY_FILTER)
#include <ngx_http_proxy_filter_module.h>
#endif
#if (NGX_HTTP_GRPC_FILTER)
#include <ngx_http_grpc_filter_module.h>
#endif


#if !(NGX_HTTP_PROXY_FILTER)

typedef struct {
    ngx_str_t                  credentials;
} ngx_http_proxy_auth_basic_ctx_t;

#endif


typedef struct {
#if (NGX_EXPR)
    ngx_array_t               *enabled;
    ngx_array_t               *username;
    ngx_array_t               *password;
#else
    ngx_flag_t                 enabled;

    ngx_http_complex_value_t  *username;
    ngx_http_complex_value_t  *password;
#endif

    ngx_array_t               *bypass;
} ngx_http_proxy_auth_basic_loc_conf_t;


static void *ngx_http_proxy_auth_basic_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_proxy_auth_basic_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child);
static ngx_int_t ngx_http_proxy_auth_basic_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_proxy_auth_basic_build_credentials(
    ngx_http_request_t *r, ngx_str_t *credentials);

#if (NGX_HTTP_PROXY_FILTER)
static ngx_int_t ngx_http_proxy_auth_basic_proxy_filter(ngx_http_request_t *r,
    ngx_http_proxy_filter_ctx_t *ctx);
#endif
#if (NGX_HTTP_GRPC_FILTER)
static ngx_int_t ngx_http_proxy_auth_basic_grpc_filter(ngx_http_request_t *r,
    ngx_http_grpc_filter_ctx_t *ctx);
#endif
#if (NGX_HTTP_PROXY_FILTER || NGX_HTTP_GRPC_FILTER)
static ngx_int_t ngx_http_proxy_auth_basic_filter(ngx_http_request_t *r,
    ngx_list_t *headers);
static ngx_int_t ngx_http_proxy_auth_basic_set_header(ngx_http_request_t *r,
    ngx_list_t *headers, const ngx_str_t *key, ngx_uint_t hash,
    ngx_str_t *value);
#endif
#if !(NGX_HTTP_PROXY_FILTER)
static ngx_int_t ngx_http_proxy_auth_basic_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_http_proxy_auth_basic_variable_credentials(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_proxy_auth_basic_handler(ngx_http_request_t *r);
#endif


#if (NGX_HTTP_PROXY_FILTER || NGX_HTTP_GRPC_FILTER)
static ngx_str_t ngx_http_proxy_auth_basic_authorization =
    ngx_string("Authorization");
#endif
static ngx_str_t ngx_http_proxy_auth_basic_authorization_lc =
    ngx_string("authorization");
static ngx_str_t ngx_http_proxy_auth_basic_prefix =
    ngx_string("Basic ");

static ngx_uint_t  ngx_http_proxy_auth_basic_authorization_hash;


static ngx_command_t  ngx_http_proxy_auth_basic_commands[] = {

    { ngx_string("proxy_auth_basic"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_FLAG,
#if (NGX_EXPR)
      ngx_conf_set_conditional_flag_slot,
#else
      ngx_conf_set_flag_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_basic_loc_conf_t, enabled),
      NULL },

    { ngx_string("proxy_auth_basic_bypass"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_set_predicate_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_basic_loc_conf_t, bypass),
      NULL },

    { ngx_string("proxy_auth_basic_username"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_http_set_expr_complex_value_slot,
#else
      ngx_http_set_complex_value_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_basic_loc_conf_t, username),
      NULL },

    { ngx_string("proxy_auth_basic_password"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF
#if (NGX_EXPR)
                        |NGX_HTTP_MAIN_WHEN_CONF|NGX_HTTP_SRV_WHEN_CONF
                        |NGX_HTTP_LOC_WHEN_CONF
#endif
                        |NGX_CONF_TAKE1,
#if (NGX_EXPR)
      ngx_http_set_expr_complex_value_slot,
#else
      ngx_http_set_complex_value_slot,
#endif
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_auth_basic_loc_conf_t, password),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_proxy_auth_basic_module_ctx = {
#if (NGX_HTTP_PROXY_FILTER)
    NULL,                                      /* preconfiguration */
#else
    ngx_http_proxy_auth_basic_add_variables,   /* preconfiguration */
#endif
    ngx_http_proxy_auth_basic_init,            /* postconfiguration */

    NULL,                                      /* create main configuration */
    NULL,                                      /* init main configuration */

    NULL,                                      /* create server configuration */
    NULL,                                      /* merge server configuration */

    ngx_http_proxy_auth_basic_create_loc_conf, /* create location config */
    ngx_http_proxy_auth_basic_merge_loc_conf   /* merge location config */
};


ngx_module_t  ngx_http_proxy_auth_basic_module = {
    NGX_MODULE_V1,
    &ngx_http_proxy_auth_basic_module_ctx,      /* module context */
    ngx_http_proxy_auth_basic_commands,         /* module directives */
    NGX_HTTP_MODULE,                            /* module type */
    NULL,                                       /* init master */
    NULL,                                       /* init module */
    NULL,                                       /* init process */
    NULL,                                       /* init thread */
    NULL,                                       /* exit thread */
    NULL,                                       /* exit process */
    NULL,                                       /* exit master */
    NGX_MODULE_V1_PADDING
};


#if !(NGX_HTTP_PROXY_FILTER)

static ngx_http_variable_t  ngx_http_proxy_auth_basic_vars[] = {

    { ngx_string("proxy_auth_basic_credentials"), NULL,
      ngx_http_proxy_auth_basic_variable_credentials,
      0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

      ngx_http_null_variable
};


static ngx_int_t
ngx_http_proxy_auth_basic_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var, *v;

    for (v = ngx_http_proxy_auth_basic_vars; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_auth_basic_variable_credentials(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_proxy_auth_basic_ctx_t  *ctx;
    ngx_list_part_t                  *part;
    ngx_table_elt_t                  *header;
    ngx_uint_t                        i;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_auth_basic_module);

    if (ctx && ctx->credentials.len) {
        v->len = ctx->credentials.len;
        v->data = ctx->credentials.data;
        v->valid = 1;
        v->no_cacheable = 0;
        v->not_found = 0;

        return NGX_OK;
    }

    part = &r->headers_in.headers.part;
    header = part->elts;

    for (i = 0; /* void */; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            header = part->elts;
            i = 0;
        }

        if (header[i].hash == 0 || header[i].lowcase_key == NULL) {
            continue;
        }

        if (ngx_http_proxy_auth_basic_authorization_hash == header[i].hash
            && ngx_http_proxy_auth_basic_authorization_lc.len
               == header[i].key.len
            && ngx_strncmp(ngx_http_proxy_auth_basic_authorization_lc.data,
                           header[i].lowcase_key, header[i].key.len)
               == 0)
        {
            v->len = header[i].value.len;
            v->data = header[i].value.data;
            v->valid = 1;
            v->no_cacheable = 0;
            v->not_found = 0;

            return NGX_OK;
        }
    }

    v->not_found = 1;

    return NGX_OK;
}

#endif


static ngx_int_t
ngx_http_proxy_auth_basic_build_credentials(ngx_http_request_t *r,
    ngx_str_t *credentials)
{
    u_char                                *p;
    ngx_str_t                              username, password, userpass;
    ngx_str_t                              encoded;
    ngx_http_proxy_auth_basic_loc_conf_t  *conf;
    ngx_http_complex_value_t              *username_cv, *password_cv;

    conf = ngx_http_get_module_loc_conf(r, ngx_http_proxy_auth_basic_module);

#if (NGX_EXPR)
    if (!ngx_http_get_expr_flag_value(r, conf->enabled)) {
#else
    if (!conf->enabled) {
#endif
        return NGX_DECLINED;
    }

    switch (ngx_http_test_predicates(r, conf->bypass)) {

    case NGX_ERROR:
        return NGX_ERROR;

    case NGX_DECLINED:
        return NGX_DECLINED;

    default: /* NGX_OK */
        break;
    }

#if (NGX_EXPR)
    username_cv = ngx_http_get_expr_ptr_value(r, conf->username);
    password_cv = ngx_http_get_expr_ptr_value(r, conf->password);
#else
    username_cv = conf->username;
    password_cv = conf->password;
#endif

    if (username_cv == NULL || password_cv == NULL) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "proxy_auth_basic: username or password not configured");
        return NGX_DECLINED;
    }

    if (ngx_http_complex_value(r, username_cv, &username) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_basic: failed to evaluate username");
        return NGX_ERROR;
    }

    if (username.len == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_basic: empty username");
        return NGX_ERROR;
    }

    if (ngx_http_complex_value(r, password_cv, &password) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_basic: failed to evaluate password");
        return NGX_ERROR;
    }

    if (password.len == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "proxy_auth_basic: empty password");
        return NGX_ERROR;
    }

    userpass.len = username.len + sizeof(":") - 1 + password.len;
    userpass.data = ngx_pnalloc(r->pool, userpass.len);
    if (userpass.data == NULL) {
        return NGX_ERROR;
    }

    p = userpass.data;
    if (username.len) {
        p = ngx_cpymem(p, username.data, username.len);
    }

    *p++ = ':';

    if (password.len) {
        ngx_memcpy(p, password.data, password.len);
    }

    credentials->len = ngx_http_proxy_auth_basic_prefix.len
                       + ngx_base64_encoded_length(userpass.len);
    credentials->data = ngx_pnalloc(r->pool, credentials->len);
    if (credentials->data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(credentials->data, ngx_http_proxy_auth_basic_prefix.data,
                   ngx_http_proxy_auth_basic_prefix.len);

    encoded.data = p;
    encoded.len = credentials->len - ngx_http_proxy_auth_basic_prefix.len;

    ngx_encode_base64(&encoded, &userpass);

    credentials->len = ngx_http_proxy_auth_basic_prefix.len + encoded.len;

    return NGX_OK;
}


#if (NGX_HTTP_PROXY_FILTER)

static ngx_int_t
ngx_http_proxy_auth_basic_proxy_filter(ngx_http_request_t *r,
    ngx_http_proxy_filter_ctx_t *ctx)
{
    return ngx_http_proxy_auth_basic_filter(r, ctx->headers);
}

#endif


#if (NGX_HTTP_GRPC_FILTER)

static ngx_int_t
ngx_http_proxy_auth_basic_grpc_filter(ngx_http_request_t *r,
    ngx_http_grpc_filter_ctx_t *ctx)
{
    return ngx_http_proxy_auth_basic_filter(r, ctx->headers);
}

#endif


#if (NGX_HTTP_PROXY_FILTER || NGX_HTTP_GRPC_FILTER)

static ngx_int_t
ngx_http_proxy_auth_basic_filter(ngx_http_request_t *r, ngx_list_t *headers)
{
    ngx_int_t  rc;
    ngx_str_t  credentials;

    if (headers == NULL) {
        return NGX_DECLINED;
    }

    rc = ngx_http_proxy_auth_basic_build_credentials(r, &credentials);

    if (rc == NGX_DECLINED) {
        return NGX_DECLINED;
    }

    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_http_proxy_auth_basic_set_header(r, headers,
            &ngx_http_proxy_auth_basic_authorization,
            ngx_http_proxy_auth_basic_authorization_hash,
            &credentials);

    if (rc != NGX_OK) {
        return NGX_ERROR;
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_http_proxy_auth_basic_set_header(ngx_http_request_t *r,
    ngx_list_t *headers, const ngx_str_t *key, ngx_uint_t hash,
    ngx_str_t *value)
{
    ngx_uint_t        i;
    ngx_uint_t        matched;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    matched = 0;
    part = &headers->part;
    h = part->elts;

    for (i = 0; /* void */; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].hash == 0) {
            continue;
        }

        if (h[i].key.len != key->len) {
            continue;
        }

        if (ngx_strncasecmp(h[i].key.data, key->data, key->len) != 0) {
            continue;
        }

        if (matched) {
            h[i].hash = 0;
            h[i].value.len = 0;
            h[i].next = NULL;
            continue;
        }

        h[i].hash = hash;
        h[i].key = *key;
        h[i].value = *value;
        matched = 1;
    }

    if (matched) {
        return NGX_OK;
    }

    h = ngx_list_push(headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    ngx_memzero(h, sizeof(ngx_table_elt_t));

    h->hash = hash;
    h->key = *key;
    h->value = *value;

    h->lowcase_key = ngx_pnalloc(r->pool, h->key.len);
    if (h->lowcase_key == NULL) {
        h->hash = 0;
        return NGX_ERROR;
    }

    ngx_strlow(h->lowcase_key, h->key.data, h->key.len);

    h->next = NULL;

    return NGX_OK;
}

#endif


#if !(NGX_HTTP_PROXY_FILTER)

static ngx_int_t
ngx_http_proxy_auth_basic_handler(ngx_http_request_t *r)
{
    ngx_int_t                         rc;
    ngx_str_t                         credentials;
    ngx_http_proxy_auth_basic_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_auth_basic_module);
    if (ctx) {
        return NGX_DECLINED;
    }

    rc = ngx_http_proxy_auth_basic_build_credentials(r, &credentials);

    if (rc == NGX_DECLINED) {
        return NGX_DECLINED;
    }

    if (rc != NGX_OK) {
        return rc;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_auth_basic_ctx_t));
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    ctx->credentials = credentials;

    ngx_http_set_ctx(r, ctx, ngx_http_proxy_auth_basic_module);

    return NGX_DECLINED;
}

#endif


static void *
ngx_http_proxy_auth_basic_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_proxy_auth_basic_loc_conf_t *conf;

    conf = ngx_pcalloc(cf->pool,
                       sizeof(ngx_http_proxy_auth_basic_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

#if !(NGX_EXPR)
    conf->enabled = NGX_CONF_UNSET;
    conf->username = NGX_CONF_UNSET_PTR;
    conf->password = NGX_CONF_UNSET_PTR;
#endif

    conf->bypass = NGX_CONF_UNSET_PTR;

    return conf;
}


static char *
ngx_http_proxy_auth_basic_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child)
{
    ngx_http_proxy_auth_basic_loc_conf_t *prev = parent;
    ngx_http_proxy_auth_basic_loc_conf_t *conf = child;

#if (NGX_EXPR)
    if (ngx_conf_merge_expr_flag_value(cf, &conf->enabled, prev->enabled, 0)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_conf_merge_expr_ptr_value(cf, &conf->username, prev->username, NULL)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (ngx_conf_merge_expr_ptr_value(cf, &conf->password, prev->password, NULL)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }
#else
    ngx_conf_merge_value(conf->enabled, prev->enabled, 0);
    ngx_conf_merge_ptr_value(conf->username, prev->username, NULL);
    ngx_conf_merge_ptr_value(conf->password, prev->password, NULL);
#endif

    ngx_conf_merge_ptr_value(conf->bypass, prev->bypass, NULL);

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_proxy_auth_basic_init(ngx_conf_t *cf)
{
#if (NGX_HTTP_PROXY_FILTER)
    ngx_http_proxy_filter_pt           *ph;
    ngx_http_proxy_filter_main_conf_t  *pmcf;
#else
    ngx_http_handler_pt                *h;
    ngx_http_core_main_conf_t          *cmcf;
#endif
#if (NGX_HTTP_GRPC_FILTER)
    ngx_http_grpc_filter_pt            *gh;
    ngx_http_grpc_filter_main_conf_t   *gmcf;
#endif

    ngx_http_proxy_auth_basic_authorization_hash =
        ngx_hash_key(ngx_http_proxy_auth_basic_authorization_lc.data,
                     ngx_http_proxy_auth_basic_authorization_lc.len);

#if (NGX_HTTP_PROXY_FILTER)
    pmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_proxy_filter_module);
    if (pmcf == NULL) {
        return NGX_ERROR;
    }

    ph = ngx_array_push(&pmcf->phases[NGX_HTTP_PROXY_REQUEST_FILTER]);
    if (ph == NULL) {
        return NGX_ERROR;
    }

    *ph = ngx_http_proxy_auth_basic_proxy_filter;
#else
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_proxy_auth_basic_handler;
#endif

#if (NGX_HTTP_GRPC_FILTER)
    gmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_grpc_filter_module);
    if (gmcf == NULL) {
        return NGX_ERROR;
    }

    gh = ngx_array_push(&gmcf->phases[NGX_HTTP_GRPC_REQUEST_FILTER]);
    if (gh == NULL) {
        return NGX_ERROR;
    }

    *gh = ngx_http_proxy_auth_basic_grpc_filter;
#endif

    return NGX_OK;
}
