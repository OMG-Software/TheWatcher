# Reverse Proxy For The Dashboard

The TheWatcher server exposes only the REST API (`/api/...`, plain HTTP). It
does not serve the dashboard. A reverse proxy therefore does three jobs:

1. terminates HTTPS, which the dashboard needs because its session cookie is
   `Secure`;
2. serves the static dashboard bundle;
3. forwards `/api/` to the server.

This page lists what the proxy must do, then gives a complete example for
nginx, Apache httpd, Caddy and IIS. Pick one. Install and configure the server
first with the [Linux](linux-installation.md) or
[Windows](windows-installation.md) guide.

```text
browser --HTTPS--> proxy (watcher.example.com:443)
                     |-- /api/*  --HTTP--> TheWatcherServer 127.0.0.1:8080
                     `-- /*      static files from the dashboard bundle
```

The agents do **not** use the proxy. They connect straight to `5555/tcp` and
`5556/tcp` on the server, which are ZeroMQ, not HTTP.

## Requirements

Every example below does all of these. If you write your own configuration,
check each one, because the server enforces them.

| Requirement | Why |
| --- | --- |
| Serve the dashboard over **HTTPS** | The session cookie is `Secure`; browsers refuse to store it over plain HTTP except on `localhost`. Sign-in appears to succeed, then you are signed out at once. |
| Serve the dashboard and `/api/` from the **same host name** and from the root path (not `/thewatcher/`) | A write (POST, PUT, DELETE) carrying an `Origin` or `Referer` that differs from the API's own scheme, host and port is rejected with 403. The dashboard calls `/api/...` relative to its own origin. |
| Forward the **original `Host` header** | The API derives its own origin from `Host`. A proxy that sends `Host: 127.0.0.1:8080` makes every dashboard write fail with 403. |
| Send **`X-Forwarded-Proto: https`**, set by the proxy, never copied from the client | The API derives its scheme from this header. Without it the API thinks it is `http` and rejects writes from an `https` page. |
| Send **`X-Real-IP: <client address>`**, set by the proxy, and list the proxy in `TRUSTED_PROXIES` | Login throttling is per client address. Without `TRUSTED_PROXIES` every user shares the proxy's address and one attacker can lock everyone out. A proxy that does not overwrite `X-Real-IP` lets clients pick their own bucket. |
| Bind the API to loopback, `API_HOST=127.0.0.1` | The default `0.0.0.0` leaves the plain-HTTP API reachable around the proxy. |
| Fall back to `index.html` for unknown paths | The dashboard is a single-page app. |
| Do not cache `/api/` and do not rewrite cookies | The API sends `Cache-Control: no-store` and sets `tw_session` itself. |

If the proxy runs on a different machine from the server, set `API_HOST` to the
server's private address, allow `8080/tcp` from the proxy's address only in the
server's firewall, and set `TRUSTED_PROXIES` to the proxy's address. Anything
else that can reach port 8080 can reach the login endpoint without HTTPS.

Server settings used by all examples (`TheWatcherServer.conf`, then restart the
server):

```text
API_HOST=127.0.0.1
API_PORT=8080
TRUSTED_PROXIES=127.0.0.1,::1
```

## Where the dashboard files are

| Install | Dashboard directory |
| --- | --- |
| Linux package (server) | `/usr/share/thewatcher/dashboard` |
| FreeBSD package (server) | `/usr/local/share/thewatcher/dashboard` |
| Windows server installer | `C:\Program Files\TheWatcher\dashboard` |
| Built from source | `dashboard/dist` after `npm run build` |

The files must be readable by the web server's account. Upgrading the server
package replaces them, so the proxy picks up the new dashboard on its next
request without a restart.

Leave `VITE_API_BASE_URL` unset when you build from source: the dashboard then
calls `/api/...` on whatever origin served it, which is what these examples
rely on.

## TLS certificates

Use a certificate your browsers trust for the dashboard's host name.

- **Public host name:** Let's Encrypt. Caddy obtains and renews certificates by
  itself. For nginx or Apache use certbot (`certbot --nginx` or
  `certbot --apache`, which also edits the files below), or win-acme on
  Windows.
- **Internal host name:** a certificate from your own CA, installed on the
  proxy and trusted by your clients.

The examples use `watcher.example.com`; replace it, and the certificate paths.

## nginx

Works on Linux and Windows (use forward slashes in Windows paths, for example
`root "C:/Program Files/TheWatcher/dashboard";`).
`/etc/nginx/conf.d/thewatcher.conf`:

```nginx
# Redirect all plain HTTP to HTTPS.
server {
    listen 80;
    listen [::]:80;
    server_name watcher.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name watcher.example.com;

    ssl_certificate     /etc/letsencrypt/live/watcher.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/watcher.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # Tell browsers to use HTTPS for a year. Add `includeSubDomains` only if
    # every sub-domain is HTTPS too.
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "same-origin" always;

    # Static dashboard.
    root  /usr/share/thewatcher/dashboard;
    index index.html;

    # REST API. Keep the trailing slash on both sides: the path is passed
    # through unchanged.
    location /api/ {
        proxy_pass http://127.0.0.1:8080/api/;
        proxy_http_version 1.1;

        # `$http_host` is the Host header exactly as the browser sent it,
        # including a non-default port. The API compares it with the Origin.
        proxy_set_header Host              $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        # Overwrite, do not append: this proxy is the edge, so the client
        # address is $remote_addr. If another proxy or CDN sits in front, see
        # the note below.
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $remote_addr;

        client_max_body_size 2m;
        proxy_read_timeout   30s;
    }

    # Single-page app: unknown paths get index.html.
    location / {
        try_files $uri $uri/ /index.html;
    }
}
```

Apply:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

SELinux hosts (Fedora, Rocky) block nginx from connecting to the API port until
you allow it:

```bash
sudo setsebool -P httpd_can_network_connect 1
```

If a CDN or another proxy sits in front of nginx, `$remote_addr` is that
device. Add nginx's `ngx_http_realip_module` (`set_real_ip_from <device>;
real_ip_header X-Forwarded-For;`) so `$remote_addr` becomes the real client,
and keep `TRUSTED_PROXIES` limited to nginx itself.

## Apache httpd

Enable the modules (Debian and Ubuntu; on other distros install `mod_ssl` and
check `LoadModule` lines for the rest):

```bash
sudo a2enmod ssl proxy proxy_http headers rewrite
```

`/etc/apache2/sites-available/thewatcher.conf` (`/etc/httpd/conf.d/thewatcher.conf`
on Fedora and Rocky). On Windows (Apache Lounge) use forward slashes in paths.

```apache
# Redirect all plain HTTP to HTTPS.
<VirtualHost *:80>
    ServerName watcher.example.com
    RewriteEngine On
    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
</VirtualHost>

<VirtualHost *:443>
    ServerName watcher.example.com

    SSLEngine on
    SSLCertificateFile    /etc/letsencrypt/live/watcher.example.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/watcher.example.com/privkey.pem
    SSLProtocol           all -SSLv3 -TLSv1 -TLSv1.1

    Header always set Strict-Transport-Security "max-age=31536000"
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Referrer-Policy "same-origin"

    # Static dashboard. FallbackResource serves index.html for unknown paths
    # without touching the proxied /api/ path (a RewriteRule fallback can
    # intercept it).
    DocumentRoot "/usr/share/thewatcher/dashboard"
    <Directory "/usr/share/thewatcher/dashboard">
        Require all granted
        Options -Indexes
        AllowOverride None
        FallbackResource /index.html
    </Directory>

    # REST API. ProxyPreserveHost keeps the browser's Host header.
    ProxyPreserveHost On
    ProxyPass        "/api/" "http://127.0.0.1:8080/api/"
    ProxyPassReverse "/api/" "http://127.0.0.1:8080/api/"

    # `set` overwrites anything the client sent. mod_proxy_http adds
    # X-Forwarded-For itself.
    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader set X-Real-IP "%{REMOTE_ADDR}s"
</VirtualHost>
```

Apply:

```bash
sudo a2ensite thewatcher            # Debian and Ubuntu only
sudo apachectl configtest && sudo systemctl reload apache2   # httpd on Fedora and Rocky
```

SELinux hosts also need `sudo setsebool -P httpd_can_network_connect 1`.

## Caddy

Caddy gets and renews the certificate on its own and, by default, forwards the
original `Host`, sets `X-Forwarded-Proto` and `X-Forwarded-For` itself, and
replaces any values a client sent. Only `X-Real-IP` needs adding.
`/etc/caddy/Caddyfile` (on Windows use forward slashes in the path, quoted):

```caddyfile
watcher.example.com {
    # Static dashboard.
    root * /usr/share/thewatcher/dashboard
    encode zstd gzip

    header {
        Strict-Transport-Security "max-age=31536000"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "same-origin"
    }

    # REST API.
    handle /api/* {
        reverse_proxy 127.0.0.1:8080 {
            header_up X-Real-IP {remote_host}
        }
    }

    # Single-page app: unknown paths get index.html.
    handle {
        try_files {path} /index.html
        file_server
    }
}
```

Apply:

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Caddy needs ports 80 and 443 reachable from the internet (or a DNS challenge)
to obtain a public certificate. For an internal host name use
`tls internal` inside the site block, or `tls /path/cert.pem /path/key.pem`.

## IIS (Windows)

Needs the IIS role, the **URL Rewrite** module and **Application Request
Routing (ARR)**. These steps are the most involved of the four; use the
[checklist](#checking-it-works) afterwards.

1. Copy the bundle out of `Program Files` so IIS has its own folder and your
   `web.config` survives upgrades and uninstalls of TheWatcher. Repeat the
   two commands
   below after upgrading the server. `/E /PURGE` copies subfolders and removes
   files that no longer exist in the bundle without replacing the destination
   folder's permissions, and the `icacls` line grants IIS read access again, so
   a copy that dropped it cannot leave the site unreadable. Both are safe to
   repeat.

   ```powershell
   robocopy "C:\Program Files\TheWatcher\dashboard" C:\inetpub\thewatcher /E /PURGE /XF web.config
   icacls C:\inetpub\thewatcher /grant 'IIS_IUSRS:(OI)(CI)RX'
   ```

2. In IIS Manager, add a site named `TheWatcher` with physical path
   `C:\inetpub\thewatcher`, host name `watcher.example.com`, and **two
   bindings** for that host name: **https** on port 443 with your certificate,
   and **http** on port 80. The `http` binding is what lets the redirect rule in
   `web.config` below send visitors to HTTPS. If you do not want port 80 open,
   leave it out and delete the `HTTPS redirect` rule; check 2 below then fails
   with a refused connection, which is expected.

3. Turn on the proxy and make it keep the browser's `Host` header (without
   this the API sees `127.0.0.1:8080` and rejects writes with 403), and allow
   the two headers the rule sets:

   ```powershell
   $appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
   & $appcmd set config -section:system.webServer/proxy /enabled:True /preserveHostHeader:True /commit:apphost
   & $appcmd set config -section:system.webServer/rewrite/allowedServerVariables /+"[name='HTTP_X_FORWARDED_PROTO']" /commit:apphost
   & $appcmd set config -section:system.webServer/rewrite/allowedServerVariables /+"[name='HTTP_X_REAL_IP']" /commit:apphost
   ```

4. Save this as `C:\inetpub\thewatcher\web.config`:

   ```xml
   <?xml version="1.0" encoding="utf-8"?>
   <configuration>
     <system.webServer>
       <rewrite>
         <rules>
           <!-- Redirect plain HTTP to HTTPS. -->
           <rule name="HTTPS redirect" stopProcessing="true">
             <match url="(.*)" />
             <conditions>
               <add input="{HTTPS}" pattern="^OFF$" />
             </conditions>
             <action type="Redirect" url="https://{HTTP_HOST}/{R:1}" redirectType="Permanent" />
           </rule>

           <!-- REST API: forward to the server. The two server variables are
                set by IIS, so a client cannot supply its own. -->
           <rule name="TheWatcher API" stopProcessing="true">
             <match url="^api/(.*)" />
             <serverVariables>
               <set name="HTTP_X_FORWARDED_PROTO" value="https" />
               <set name="HTTP_X_REAL_IP" value="{REMOTE_ADDR}" />
             </serverVariables>
             <action type="Rewrite" url="http://127.0.0.1:8080/api/{R:1}" />
           </rule>

           <!-- Single-page app: unknown paths get index.html. -->
           <rule name="SPA fallback" stopProcessing="true">
             <match url=".*" />
             <conditions logicalGrouping="MatchAll">
               <add input="{REQUEST_FILENAME}" matchType="IsFile" negate="true" />
               <add input="{REQUEST_FILENAME}" matchType="IsDirectory" negate="true" />
             </conditions>
             <action type="Rewrite" url="/index.html" />
           </rule>
         </rules>
       </rewrite>

       <httpProtocol>
         <customHeaders>
           <add name="Strict-Transport-Security" value="max-age=31536000" />
           <add name="X-Content-Type-Options" value="nosniff" />
           <add name="X-Frame-Options" value="DENY" />
           <add name="Referrer-Policy" value="same-origin" />
           <remove name="X-Powered-By" />
         </customHeaders>
       </httpProtocol>
     </system.webServer>
   </configuration>
   ```

5. Run `iisreset` (or recycle the site) after the `appcmd` changes.

The server is on the same machine, so `TRUSTED_PROXIES=127.0.0.1,::1` is
correct. IIS and the TheWatcher server both run as Windows services; nothing
else listens on `8080`.

## Checking it works

Run these from any machine that can reach the proxy. `-k` is only for a
self-signed test certificate.

```bash
# 1. The dashboard loads over HTTPS (200, text/html).
curl -sI https://watcher.example.com/

# 2. Plain HTTP redirects to HTTPS (301 with a https:// Location).
curl -sI http://watcher.example.com/

# 3. /api reaches the server: 401 with a JSON body means the proxy works and
#    you are not signed in.
curl -si https://watcher.example.com/api/agents

# 4. Sign in. Expect 200 and a Set-Cookie: tw_session=...; HttpOnly; Secure.
curl -si -c /tmp/tw.jar -H 'Content-Type: application/json' \
     -d '{"username":"thewatcher","password":"<password>"}' \
     https://watcher.example.com/api/login

# 5. The API itself is not reachable from other machines (expect a timeout
#    or refusal when the proxy is on the server host).
curl -m 5 http://<server-address>:8080/api/agents
```

Then in a browser: sign in, stay signed in after a page reload, and change
something (for example a threshold or a user). A 403 on the change is the
origin check, see below.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Sign-in works but you are signed out on the next click | The page is not on HTTPS, or the proxy strips or rewrites `Set-Cookie`. The cookie is `Secure`. |
| Reading works, every change fails with 403 | The API's origin does not match the browser's. Check that the proxy forwards the browser's `Host` (nginx `$http_host`, Apache `ProxyPreserveHost On`, IIS `preserveHostHeader`) and sets `X-Forwarded-Proto: https`. Also check the dashboard and `/api/` share one host name. |
| 502 Bad Gateway or 503 | The server is not running or not listening where the proxy points. `curl -i http://127.0.0.1:8080/api/agents` on the server host. On SELinux, set `httpd_can_network_connect`. |
| Every user shares one login lockout | `TRUSTED_PROXIES` does not include the address the proxy connects from, or the proxy does not set `X-Real-IP`. A proxy on another machine connects from its own address, not `127.0.0.1`. |
| Refreshing a dashboard page gives 404 | The single-page fallback to `index.html` is missing. |
| Blank page after an upgrade | The browser cached the old `index.html`. Hard reload; on IIS repeat the `robocopy`. |
| `/api/...` returns the dashboard's HTML | The `/api/` rule is below the fallback rule (IIS) or the `location` does not match (nginx). |

See also the residual-risk notes in the [Threat model](threat-model.md) and the
`TRUSTED_PROXIES` entry in [Configuration](configuration.md).
