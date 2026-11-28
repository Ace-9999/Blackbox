"""Regression tests for the backend review findings (team/scoring, auth, backups, docker)."""
import re
import unittest
from datetime import datetime, timedelta

from tests.ui_fixture import seed, app, Settings
from models import db
from models.user import User
from models.team import Team
from models.challenge import Challenge
from models.submission import Solve
from models.settings import DockerSettings
from services.scoring import ScoringService
from services.backup_sql import sql_literal, split_sql_statements, insert_statement


class ReviewFixes(unittest.TestCase):
    def setUp(self):
        seed()
        self.client = app.test_client()

    def token(self, path='/login'):
        response = self.client.get(path)
        return re.search(r'name="csrf-token" content="([^"]+)"', response.text).group(1)

    def login(self, username='preview-player', password='PreviewOnly123!'):
        return self.client.post('/login', data={'username': username, 'password': password, 'csrf_token': self.token()})

    def _solo_user(self, name='solo-player'):
        user = User(username=name, email=f'{name}@example.test', is_verified=True)
        user.set_password('PreviewOnly123!')
        db.session.add(user)
        db.session.flush()
        return user

    # --- Team and scoring ---------------------------------------------------

    def test_team_required_switch_saves_enforced_key(self):
        self.login('preview-admin')
        token = self.token('/admin/settings')
        self.client.post('/admin/settings/event-config', data={
            'csrf_token': token, 'teams_enabled': 'on', 'require_team_for_challenges': 'on',
            'first_blood_bonus': '0'})
        with app.app_context():
            self.assertTrue(Settings.get('require_team_for_challenges', type='bool'))
        page = self.client.get('/admin/settings').text
        self.assertRegex(page, r'id="require_team_for_challenges"[^>]*\n?[^>]*checked')

    def test_solo_solve_does_not_lower_value_or_take_first_blood_in_team_mode(self):
        with app.app_context():
            challenge = db.session.get(Challenge, 1)
            challenge.is_dynamic, challenge.decay_solves = True, 10
            solo = self._solo_user()
            db.session.add(Solve(user_id=solo.id, team_id=None, challenge_id=1, points_earned=100))
            db.session.commit()
            self.assertEqual(challenge.get_solves_count(), 0)
            self.assertEqual(challenge.get_current_points(), 100)
        self.login()
        response = self.client.post('/challenges/1/submit', data={'flag': 'CYSCOM{local_preview}', 'csrf_token': self.token('/challenges/1')})
        self.assertTrue(response.json['success'], response.json)
        with app.app_context():
            team_solve = Solve.query.filter_by(challenge_id=1, team_id=1).one()
            self.assertTrue(team_solve.is_first_blood)

    def test_solver_list_follows_teams_enabled_not_team_mode(self):
        with app.app_context():
            Settings.set('team_mode', False, 'bool')  # legacy key must not matter
            db.session.add(Solve(user_id=2, team_id=1, challenge_id=1, points_earned=100))
            db.session.commit()
        self.login()
        page = self.client.get('/challenges/1').text
        self.assertIn('Packet Inspectors', page)

    def test_individual_mode_ignores_stored_team(self):
        with app.app_context():
            Settings.set('teams_enabled', False, 'bool')
            db.session.add(Solve(user_id=1, team_id=1, challenge_id=1, points_earned=100))  # teammate-era solve
            db.session.commit()
            player = db.session.get(User, 2)
            self.assertIsNone(player.get_team())
            self.assertFalse(db.session.get(Challenge, 1).is_solved_by_user(player.id))
            self.assertEqual(player.get_score(), 0)
            board = {row['name']: row['score'] for row in ScoringService.get_scoreboard(team_based=False)}
            self.assertEqual(board['preview-player'], 0)

    def test_user_can_solve_again_for_new_team(self):
        with app.app_context():
            db.session.add(Solve(user_id=2, team_id=1, challenge_id=1, points_earned=100))
            new_team = Team(name='Second Team', invite_code='SECOND01', captain_id=2)
            db.session.add(new_team)
            db.session.flush()
            db.session.get(User, 2).team_id = new_team.id
            db.session.commit()
            new_team_id = new_team.id
        self.login()
        response = self.client.post('/challenges/1/submit', data={'flag': 'CYSCOM{local_preview}', 'csrf_token': self.token('/challenges/1')})
        self.assertTrue(response.json['success'], response.json)
        with app.app_context():
            self.assertEqual(Solve.query.filter_by(challenge_id=1, team_id=new_team_id).count(), 1)

    def test_solver_list_hides_post_freeze_solves(self):
        from services.standings import set_frozen
        with app.app_context():
            set_frozen(True)
            db.session.add(Solve(user_id=2, team_id=1, challenge_id=1, points_earned=100,
                                 solved_at=datetime.utcnow() + timedelta(minutes=5)))
            db.session.commit()
        self.login()
        self.assertNotIn('Packet Inspectors', self.client.get('/challenges/1').text)

    # --- Auth ---------------------------------------------------------------

    def test_verification_token_rejected_for_password_reset(self):
        from utils.email import generate_confirmation_token, generate_password_reset_token, verify_password_reset_token
        with app.test_request_context():
            verify_token = generate_confirmation_token('player@example.test')
            self.assertIsNone(verify_password_reset_token(verify_token))
            user = User.query.filter_by(username='preview-player').one()
            reset_token = generate_password_reset_token(user)
            self.assertEqual(verify_password_reset_token(reset_token).id, user.id)
            user.set_password('ChangedPassword1!')
            db.session.commit()
            self.assertIsNone(verify_password_reset_token(reset_token))

    def test_login_is_rate_limited_in_app(self):
        for _ in range(10):
            self.login(password='wrong-password')
        response = self.login()  # correct password, but the account is throttled
        self.assertEqual(response.status_code, 429)

    def test_mail_env_config_is_used(self):
        from utils.email import get_mail_settings, email_configured
        with app.test_request_context():
            app.config.update(MAIL_USERNAME='env-sender@example.test', MAIL_PASSWORD='secret')
            try:
                self.assertEqual(get_mail_settings()['username'], 'env-sender@example.test')
                self.assertTrue(email_configured())
            finally:
                app.config.update(MAIL_USERNAME='', MAIL_PASSWORD='')

    # --- Admin --------------------------------------------------------------

    def test_circular_prerequisite_rejected(self):
        with app.app_context():
            db.session.add(Challenge(name='Second', description='x', category='Web', flag='CYSCOM{b}', initial_points=50))
            db.session.commit()
        self.login('preview-admin')
        token = self.token('/admin/settings')
        first = self.client.post('/admin/branching/prerequisites', data={'challenge_id': '2', 'prerequisite_challenge_id': '1', 'csrf_token': token})
        self.assertTrue(first.json['success'], first.json)
        cycle = self.client.post('/admin/branching/prerequisites', data={'challenge_id': '1', 'prerequisite_challenge_id': '2', 'csrf_token': token})
        self.assertEqual(cycle.status_code, 400)
        self.assertIn('Circular', cycle.json['message'])

    # --- Backups / Docker ---------------------------------------------------

    def test_sql_literals_escape_backslashes_and_split_safely(self):
        value = "C:\\temp\\new;\nline 'quoted'; end"
        statement = insert_statement('t', ['a', 'b'], [value, None])
        self.assertNotIn('\n', statement)
        self.assertEqual(sql_literal(b'\x00\xff'), "X'00ff'")
        dump = f"-- header\nSET FOREIGN_KEY_CHECKS=0;\n{statement}\nINSERT INTO `t` VALUES ('old;\nstyle'' value');\n"
        statements = split_sql_statements(dump)
        self.assertEqual(len(statements), 3)
        self.assertEqual(statements[1], statement)
        self.assertIn("'old;\nstyle'' value'", statements[2])

    def test_image_allowlist_is_not_a_loose_prefix(self):
        settings = DockerSettings(allowed_repositories='trusted/image\nctf-*\nregistry.example.com/ctf/')
        self.assertTrue(settings.is_image_allowed('trusted/image'))
        self.assertTrue(settings.is_image_allowed('trusted/image:1.2'))
        self.assertFalse(settings.is_image_allowed('trusted/image-malicious'))
        self.assertTrue(settings.is_image_allowed('ctf-web:latest'))
        self.assertTrue(settings.is_image_allowed('registry.example.com/ctf/pwn:2'))
        self.assertFalse(settings.is_image_allowed('registry.example.com/ctfx/pwn'))


if __name__ == '__main__':
    unittest.main()
