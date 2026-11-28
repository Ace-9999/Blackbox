"""Single place that decides how participation is scored.

Every gameplay path (challenge list/detail, submission, hints, containers,
scoring, solver lists) asks these helpers instead of reading settings or
``User.team_id`` directly, so the competition cannot run in two modes at once.

- ``teams_enabled()``: teams are the scoring unit (scoreboard ranks teams).
- ``team_required()``: participants must be in a team to view/solve challenges.
- ``counted_solves(query)``: restrict a Solve query to the solves that count
  towards dynamic value and first blood in the current mode. With teams
  enabled only team-owned solves count (solo entrants are not ranked), so a
  solo solve cannot lower a challenge's value or take first blood.
"""
from models import db


def teams_enabled():
    from models.settings import Settings
    return Settings.get('teams_enabled', default=True, type='bool')


def team_required():
    from models.settings import Settings
    return teams_enabled() and Settings.get('require_team_for_challenges', default=False, type='bool')


def counted_solves(query, team_mode=None):
    """Filter a ``Solve`` query to the solves that count in the current mode."""
    from models.submission import Solve
    if team_mode is None:
        team_mode = teams_enabled()
    query = query.filter(Solve.challenge_id.isnot(None))
    if team_mode:
        query = query.filter(Solve.team_id.isnot(None))
    return query


def counted_solve_count(challenge_id, team_mode=None):
    """Number of distinct ranked entrants (teams or users) that solved a challenge."""
    from models.submission import Solve
    if team_mode is None:
        team_mode = teams_enabled()
    owner = Solve.team_id if team_mode else Solve.user_id
    query = counted_solves(db.session.query(db.func.count(db.distinct(owner))), team_mode)
    return query.filter(Solve.challenge_id == challenge_id).scalar() or 0
