-- Red Team POC DB initialization
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
GRANT ALL PRIVILEGES ON DATABASE redteam_db TO rt_user;
