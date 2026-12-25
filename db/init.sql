-- Runs once, when the PostgreSQL volume is first created.
\getenv app_password GUARD_DB_PASSWORD
CREATE ROLE guard_app LOGIN PASSWORD :'app_password';
CREATE DATABASE guard;
CREATE DATABASE guard_test;
\c guard
\ir /schema.sql
\c guard_test
\ir /schema.sql
