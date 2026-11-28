-- Allow a user who changed teams to solve a challenge for the new team.
-- Replaces UNIQUE(user_id, challenge_id) with UNIQUE(user_id, team_id, challenge_id).
-- Also applied automatically at startup by scripts/db_schema.py (idempotent).
CREATE UNIQUE INDEX unique_user_team_challenge ON solves (user_id, team_id, challenge_id);
ALTER TABLE solves DROP INDEX unique_user_challenge;
