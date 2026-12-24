-- Runs once, on an empty data volume, as the superuser. The server never gets the superuser or the owner login.
\getenv owner_password OWNER_PASSWORD
\getenv app_password APP_PASSWORD
\getenv platform_password PLATFORM_PASSWORD

-- The group roles of the migrations. The migrations skip a role that exists, so the owner needs no CREATEROLE right.
CREATE ROLE heimdall_app NOLOGIN;
CREATE ROLE heimdall_platform NOLOGIN;

CREATE ROLE heimdall_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE heimdall_app_login LOGIN PASSWORD :'app_password' IN ROLE heimdall_app;
CREATE ROLE heimdall_platform_login LOGIN PASSWORD :'platform_password' IN ROLE heimdall_platform;

ALTER DATABASE heimdall OWNER TO heimdall_owner;
