BEGIN;
CREATE TABLE recipe_smoke(id integer PRIMARY KEY);
INSERT INTO recipe_smoke VALUES (1);
DO $$ BEGIN IF (SELECT count(*) FROM recipe_smoke) <> 1 THEN RAISE EXCEPTION 'smoke failed'; END IF; END $$;
ROLLBACK;
