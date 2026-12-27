//! The directives of NGINX that need no translation, and those that have none.

const ITSELF: &str = "the gateway does this by itself";
const PROCESS: &str = "systemd, or whatever starts the gateway, decides this";
const THREADS: &str =
  "the gateway uses all processors, with one process, or as many as limits.threads says";
const BUFFERS: &str = "the gateway passes bodies on in small pieces, with buffers of its own";
const TEMP: &str = "the gateway keeps bodies in memory, and long ones in limits.buffer_folder";
const TABLES: &str = "tables grow by themselves";
const TLS: &str = "the gateway only offers what is safe today, and there is nothing to choose";
const SESSIONS: &str = "sessions of TLS are resumed with tickets, whose keys change by themselves";
const FILES: &str = "files are opened anew, and a change counts at once";
const NAMES: &str =
  "names are asked again every pool.resolve_seconds with the resolver of the system";
const CONNECTIONS: &str =
  "connections to servers stay open and are used again, up to keep.connections of a pool";
const LOGS: &str = "[[error_logs]] decides with level, when and virtual_servers what is written";
const MODULE: &str = "there are no modules to load";
const VERSION: &str = "no answer says which version the gateway has";

/// Why a directive can be left out.
pub fn not_needed(name: &str) -> Option<&'static str> {
  Some(match name {
    "events" | "worker_connections" | "multi_accept" | "use" | "accept_mutex" => {
      "connections are taken as they come, up to limits.connections"
    }
    "worker_processes"
    | "worker_cpu_affinity"
    | "worker_priority"
    | "thread_pool"
    | "aio"
    | "aio_write" => THREADS,
    "user"
    | "pid"
    | "daemon"
    | "master_process"
    | "worker_rlimit_nofile"
    | "worker_rlimit_core"
    | "working_directory"
    | "worker_shutdown_timeout"
    | "env"
    | "lock_file"
    | "timer_resolution"
    | "pcre_jit"
    | "ssl_engine"
    | "ssl_object_cache_inheritable" => PROCESS,
    "log_not_found" | "log_subrequest" | "rewrite_log" | "debug_connection" => LOGS,
    "load_module" => MODULE,
    "server_tokens" => VERSION,
    "sendfile"
    | "sendfile_max_chunk"
    | "tcp_nopush"
    | "tcp_nodelay"
    | "directio"
    | "directio_alignment"
    | "output_buffers"
    | "postpone_output"
    | "read_ahead"
    | "reset_timedout_connection"
    | "lingering_close"
    | "lingering_time"
    | "lingering_timeout"
    | "send_lowat"
    | "keepalive_disable"
    | "msie_padding"
    | "msie_refresh"
    | "chunked_transfer_encoding"
    | "connection_pool_size"
    | "request_pool_size"
    | "keepalive_requests"
    | "keepalive_time"
    | "http2"
    | "http2_push"
    | "http2_push_preload"
    | "http2_max_concurrent_streams"
    | "http2_max_field_size"
    | "http2_max_header_size"
    | "http2_body_preread_size"
    | "http2_chunk_size"
    | "http2_recv_buffer_size"
    | "http2_recv_timeout"
    | "http2_idle_timeout"
    | "http2_max_requests"
    | "http2_max_concurrent_pushes"
    | "http3"
    | "http3_hq"
    | "http3_max_concurrent_streams"
    | "http3_stream_buffer_size"
    | "quic_retry"
    | "quic_gso"
    | "quic_bpf"
    | "quic_host_key"
    | "quic_active_connection_id_limit"
    | "if_modified_since"
    | "etag"
    | "max_ranges"
    | "ignore_invalid_headers"
    | "underscores_in_headers"
    | "merge_slashes"
    | "gzip_vary"
    | "gzip_http_version"
    | "gzip_disable"
    | "gzip_proxied"
    | "gunzip"
    | "real_ip_recursive"
    | "absolute_redirect"
    | "port_in_redirect"
    | "server_name_in_redirect"
    | "preread_timeout"
    | "preread_buffer_size"
    | "variables_hash_bucket_size" => ITSELF,
    "types_hash_max_size"
    | "types_hash_bucket_size"
    | "server_names_hash_max_size"
    | "server_names_hash_bucket_size"
    | "map_hash_max_size"
    | "map_hash_bucket_size"
    | "variables_hash_max_size"
    | "proxy_headers_hash_max_size"
    | "proxy_headers_hash_bucket_size" => TABLES,
    "client_body_buffer_size"
    | "client_header_buffer_size"
    | "large_client_header_buffers"
    | "gzip_buffers"
    | "gzip_comp_level"
    | "brotli_comp_level"
    | "brotli_window"
    | "brotli_buffers"
    | "zstd_comp_level"
    | "zstd_buffers"
    | "proxy_buffering"
    | "proxy_buffers"
    | "proxy_buffer_size"
    | "proxy_busy_buffers_size"
    | "proxy_request_buffering"
    | "proxy_max_temp_file_size"
    | "proxy_temp_file_write_size"
    | "fastcgi_buffering"
    | "fastcgi_buffers"
    | "fastcgi_buffer_size"
    | "fastcgi_busy_buffers_size"
    | "fastcgi_request_buffering"
    | "fastcgi_max_temp_file_size"
    | "fastcgi_temp_file_write_size"
    | "grpc_buffer_size"
    | "client_body_in_file_only"
    | "client_body_in_single_buffer" => BUFFERS,
    "client_body_temp_path"
    | "proxy_temp_path"
    | "fastcgi_temp_path"
    | "uwsgi_temp_path"
    | "scgi_temp_path" => TEMP,
    "open_file_cache"
    | "open_file_cache_valid"
    | "open_file_cache_min_uses"
    | "open_file_cache_errors"
    | "open_log_file_cache" => FILES,
    "ssl_ciphers"
    | "ssl_prefer_server_ciphers"
    | "ssl_dhparam"
    | "ssl_ecdh_curve"
    | "ssl_conf_command"
    | "ssl_buffer_size"
    | "proxy_ssl_ciphers"
    | "proxy_ssl_session_reuse"
    | "ssl_verify_depth"
    | "proxy_ssl_verify_depth" => TLS,
    "ssl_session_cache"
    | "ssl_session_timeout"
    | "ssl_session_tickets"
    | "ssl_session_ticket_key"
    | "ssl_handshake_timeout" => SESSIONS,
    "resolver" | "resolver_timeout" => NAMES,
    "keepalive"
    | "keepalive_timeout"
    | "proxy_http_version"
    | "proxy_socket_keepalive"
    | "fastcgi_socket_keepalive"
    | "zone"
    | "ntlm"
    | "upstream_conf" => CONNECTIONS,
    "proxy_cache_lock"
    | "proxy_cache_lock_timeout"
    | "proxy_cache_lock_age"
    | "proxy_cache_revalidate"
    | "fastcgi_cache_lock"
    | "fastcgi_cache_lock_timeout"
    | "fastcgi_cache_lock_age"
    | "fastcgi_cache_revalidate"
    | "proxy_cache_convert_head" => {
      "of several requests for the same thing only one goes to the server, and old answers are \
       asked for anew with their mark"
    }
    "proxy_cache_min_uses"
    | "fastcgi_cache_min_uses"
    | "proxy_cache_methods"
    | "fastcgi_cache_methods" => "answers to GET and HEAD are kept from the first one on",
    "limit_req_log_level"
    | "limit_conn_log_level"
    | "auth_delay"
    | "log_format_escape"
    | "fastcgi_next_upstream_tries" => ITSELF,
    "send_timeout" => "a client that takes nothing for limits.idle_timeout_seconds is given up",
    "autoindex_exact_size" | "autoindex_localtime" | "autoindex_format" => {
      "a list of files has sizes and times, as a page or as JSON, whatever the client asks for"
    }
    "status_zone"
    | "stub_status"
    | "vhost_traffic_status"
    | "vhost_traffic_status_zone"
    | "vhost_traffic_status_display"
    | "vhost_traffic_status_display_format" => {
      "numbers about everything are at [metrics] for Prometheus, and in `limentin status`"
    }
    "proxy_pass_request_body" | "fastcgi_pass_request_body" => {
      "a service that is asked about a client gets its headers and never the body"
    }
    "charset_types" => "the character set is written behind all types of text",
    "pagespeed" | "passenger_enabled" => MODULE,
    _ => return None,
  })
}

/// Those that the translation reads itself. When none of its parts needed one, it had no effect.
pub const HANDLED: &[&str] = &[
  "absolute_redirect",
  "access_log",
  "add_header",
  "alias",
  "allow",
  "auth_basic",
  "auth_basic_user_file",
  "auth_request",
  "auth_request_set",
  "autoindex",
  "brotli",
  "brotli_min_length",
  "brotli_static",
  "brotli_types",
  "break",
  "charset",
  "client_body_timeout",
  "client_header_timeout",
  "client_max_body_size",
  "default_type",
  "deny",
  "error_log",
  "error_page",
  "expires",
  "fastcgi_cache",
  "fastcgi_cache_background_update",
  "fastcgi_cache_bypass",
  "fastcgi_cache_key",
  "fastcgi_cache_path",
  "fastcgi_cache_use_stale",
  "fastcgi_cache_valid",
  "fastcgi_connect_timeout",
  "fastcgi_hide_header",
  "fastcgi_ignore_headers",
  "fastcgi_index",
  "fastcgi_intercept_errors",
  "fastcgi_keep_conn",
  "fastcgi_next_upstream",
  "fastcgi_no_cache",
  "fastcgi_param",
  "fastcgi_pass",
  "fastcgi_pass_header",
  "fastcgi_read_timeout",
  "fastcgi_send_timeout",
  "fastcgi_split_path_info",
  "geo",
  "grpc_connect_timeout",
  "grpc_pass",
  "grpc_read_timeout",
  "grpc_send_timeout",
  "grpc_set_header",
  "gzip",
  "gzip_min_length",
  "gzip_static",
  "gzip_types",
  "if",
  "index",
  "internal",
  "limit_conn",
  "limit_conn_dry_run",
  "limit_conn_status",
  "limit_conn_zone",
  "limit_rate",
  "limit_req",
  "limit_req_dry_run",
  "limit_req_status",
  "limit_req_zone",
  "listen",
  "location",
  "log_format",
  "map",
  "proxy_cache",
  "proxy_cache_background_update",
  "proxy_cache_bypass",
  "proxy_cache_key",
  "proxy_cache_path",
  "proxy_cache_use_stale",
  "proxy_cache_valid",
  "proxy_connect_timeout",
  "proxy_cookie_domain",
  "proxy_cookie_flags",
  "proxy_cookie_path",
  "proxy_hide_header",
  "proxy_ignore_headers",
  "proxy_intercept_errors",
  "proxy_next_upstream",
  "proxy_next_upstream_timeout",
  "proxy_next_upstream_tries",
  "proxy_no_cache",
  "proxy_pass",
  "proxy_pass_header",
  "proxy_protocol",
  "proxy_read_timeout",
  "proxy_redirect",
  "proxy_send_timeout",
  "proxy_set_header",
  "proxy_ssl_certificate",
  "proxy_ssl_certificate_key",
  "proxy_ssl_name",
  "proxy_ssl_protocols",
  "proxy_ssl_server_name",
  "proxy_ssl_trusted_certificate",
  "proxy_ssl_verify",
  "proxy_timeout",
  "real_ip_header",
  "recursive_error_pages",
  "return",
  "rewrite",
  "root",
  "satisfy",
  "server",
  "server_name",
  "set",
  "set_real_ip_from",
  "split_clients",
  "ssl_certificate",
  "ssl_certificate_key",
  "ssl_client_certificate",
  "ssl_crl",
  "ssl_early_data",
  "ssl_protocols",
  "ssl_stapling",
  "ssl_stapling_verify",
  "ssl_trusted_certificate",
  "ssl_verify_client",
  "try_files",
  "types",
  "upstream",
  "valid_referers",
];

/// Why a directive has no translation, and what helps instead.
pub fn without_counterpart(name: &str) -> Option<&'static str> {
  Some(match name {
    "sub_filter"
    | "sub_filter_once"
    | "sub_filter_types"
    | "sub_filter_last_modified"
    | "subs_filter"
    | "subs_filter_types" => {
      "the plugin replace-text changes the text of answers: see plugins/ and [[plugins]]"
    }
    "uwsgi_pass" | "scgi_pass" | "memcached_pass" => {
      "the gateway speaks HTTP, gRPC and FastCGI with servers. Most servers for Python and Ruby \
       also speak HTTP"
    }
    "mail" => "the gateway doesn't know the protocols of mail. A stream can pass their ports on",
    "ssi"
    | "xslt_stylesheet"
    | "xslt_types"
    | "xml_entities"
    | "image_filter"
    | "image_filter_buffer"
    | "image_filter_jpeg_quality"
    | "addition_types"
    | "add_before_body"
    | "add_after_body"
    | "mp4"
    | "mp4_buffer_size"
    | "mp4_max_buffer_size"
    | "flv"
    | "hls"
    | "random_index"
    | "empty_gif" => "the gateway doesn't change the content of answers. A plugin can",
    "dav_methods" | "dav_access" | "create_full_put_path" | "dav_ext_methods" => {
      "files are only read, never written"
    }
    "geoip_country" | "geoip_city" | "geoip_org" | "geoip2" => {
      "a table with kind = \"place\" looks up the country of an address in the database of MaxMind"
    }
    "userid" | "userid_name" | "userid_domain" | "userid_expires" | "userid_path" => {
      "visitor_cookie of a virtual server tells visitors apart"
    }
    "secure_link" | "secure_link_md5" | "secure_link_secret" => {
      "the rule signed_link checks links, but with signatures of its own: `limentin sign` makes them"
    }
    "auth_jwt" | "auth_jwt_key_file" | "auth_jwt_key_request" | "auth_oidc" => {
      "the rules token and sign_in do this with [[tokens]] and [[sign_ins]]"
    }
    "modsecurity"
    | "modsecurity_rules"
    | "modsecurity_rules_file"
    | "SecRulesEnabled"
    | "MainRules" => "[[filters]] look for attacks with the rules of OWASP",
    "ssl_reject_handshake" => {
      "a client that asks for an unknown host gets the default certificate, and then the answer of \
       the default virtual server"
    }
    "ssl_password_file" | "proxy_ssl_password_file" => {
      "the gateway reads only keys without a password"
    }
    "add_trailer"
    | "proxy_method"
    | "proxy_set_body"
    | "proxy_pass_request_headers"
    | "proxy_bind"
    | "fastcgi_bind"
    | "slice"
    | "proxy_cache_purge"
    | "fastcgi_cache_purge" => "nothing here does the same",
    "perl" | "perl_set" | "perl_modules" | "perl_require" => "a plugin can do what a script did",
    _ if name.contains("lua") || name.starts_with("js_") => "a plugin can do what a script did",
    _ if name.starts_with("uwsgi_") || name.starts_with("scgi_") => {
      "the gateway speaks HTTP, gRPC and FastCGI with servers"
    }
    _ => return None,
  })
}
