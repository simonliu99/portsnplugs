DELETE FROM login_attempts WHERE bucket = 'global';

CREATE TABLE auth_restore_state (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    generation TEXT NOT NULL CHECK (length(generation) = 32 AND generation NOT GLOB '*[^0-9a-f]*')
) STRICT;

INSERT INTO auth_restore_state VALUES (1, lower(hex(randomblob(16))));
