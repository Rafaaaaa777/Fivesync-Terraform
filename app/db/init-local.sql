-- Executado uma vez pelo container do Postgres local (docker-compose) para
-- criar os dois bancos. As tabelas dentro de cada um são criadas pelo
-- próprio server.js ao iniciar.
CREATE DATABASE fivesyncapp;
CREATE DATABASE fivesyncadmin;
