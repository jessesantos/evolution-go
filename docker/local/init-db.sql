-- Inicialização única do volume PostgreSQL do stack local do fork.
-- Roda apenas na primeira subida do volume, pelo entrypoint oficial.
-- As senhas vêm do ambiente do container; nenhum valor fica no arquivo.
\set ON_ERROR_STOP on
\getenv auth_password EVOGO_AUTH_DB_PASSWORD
\getenv users_password EVOGO_USERS_DB_PASSWORD

\if :{?auth_password}
\else
  \warn 'EVOGO_AUTH_DB_PASSWORD ausente no ambiente do container postgres'
  \quit 1
\endif

\if :{?users_password}
\else
  \warn 'EVOGO_USERS_DB_PASSWORD ausente no ambiente do container postgres'
  \quit 1
\endif

-- Roles e bancos próprios: a aplicação usa um DSN para cada um.
CREATE ROLE evogo_auth LOGIN PASSWORD :'auth_password';
CREATE ROLE evogo_users LOGIN PASSWORD :'users_password';
CREATE DATABASE evogo_auth OWNER evogo_auth;
CREATE DATABASE evogo_users OWNER evogo_users;
