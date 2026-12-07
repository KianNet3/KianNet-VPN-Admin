-- Apply once to an existing D1 database before deploying the credential-enforcing Worker.
ALTER TABLE devices ADD COLUMN device_secret_hash TEXT NOT NULL DEFAULT '';
