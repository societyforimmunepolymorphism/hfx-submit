"""`submissions.phycus` adapts the PHYCUS step to the pipeline, and the whole tail runs end to end.
Zenodo and GitHub are the in-memory fakes from the other test modules; nothing touches a network."""

import functools

import pytest
from django.contrib.auth import get_user_model

from accounts import zenodo as connections
from accounts.models import Profile
from submissions import archival, jobs, phycus, phycus_pr, pipeline, services
from submissions.audit import AuditEvent
from submissions.models import Submission
from submissions.states import State
from tests import test_phycus_pr as gh
from tests.factories import curator_of
from tests.test_phycus_pr import HFX_ID, INSTALL_TOKEN, FakeGitHub, make_published
from tests.test_zenodo_archival import (
    KEY1,
    TOKEN,
    FakeZenodo,
    fake_fetch,
    make_authorized,
    researcher,
)

pytestmark = pytest.mark.django_db

key = gh.key  # fixtures of the GitHub fake, reused as they are
app_env = gh.app_env


@pytest.fixture(autouse=True)
def keys(settings):
    settings.CREDENTIAL_KEYS = f"k1:{KEY1}"
    settings.ZENODO_TARGET = "sandbox"


def test_the_pipeline_finds_the_module():
    assert pipeline.phycus_handler() is phycus.open_pull_request


def test_authorized_and_approved_runs_through_to_published(
    app_env, monkeypatch, django_capture_on_commit_callbacks
):
    owner = get_user_model().objects.create_user("owner")
    Profile.objects.create(user=owner, orcid="0000-0002-1825-0097", display_name="Ada Owner")
    connections.connect(owner, researcher(owner), TOKEN)
    zen, gh = FakeZenodo(), FakeGitHub()

    real_archive, real_publish = archival.archive, archival.publish_record

    def publish(s, **kw):
        s = real_publish(s, fetch=fake_fetch, opener=zen, **kw)
        # The fake is a sandbox deposition; PHYCUS refuses those, so pretend it was zenodo.org.
        z = {**s.step_progress["zenodo"], "api_base": "https://zenodo.org/api"}
        Submission.objects.filter(pk=s.pk).update(step_progress={**s.step_progress, "zenodo": z})
        return Submission.objects.get(pk=s.pk)

    monkeypatch.setattr(
        archival, "archive", lambda s, **kw: real_archive(s, fetch=fake_fetch, opener=zen, **kw)
    )
    monkeypatch.setattr(archival, "publish_record", publish)
    monkeypatch.setattr(
        phycus_pr, "run_phycus_step", functools.partial(phycus_pr.run_phycus_step, opener=gh)
    )

    s = make_authorized(owner, State.READY_FOR_REVIEW)
    s.metadata = {**s.metadata, "hfx": {"hfxID": HFX_ID, "producer": {"name": "Ada"}}}
    s.clear_authorization()
    s.save()
    curator = get_user_model().objects.get(username="curator")
    with django_capture_on_commit_callbacks(execute=True):
        s = services.authorize(s, researcher(owner), license="CC0-1.0", request_id="r")
        s = services.approve(s, curator_of(curator))

    s.refresh_from_db()
    assert s.state == State.PUBLISHED
    assert s.step_progress["zenodo"]["published"] is True
    pr_url = s.step_progress["phycus"]["pr_url"]
    assert s.step_progress["phycus_pr"] == {"url": pr_url} and pr_url.endswith("/pull/7")
    assert len(gh.prs) == 1 and zen.count("POST", "/deposit/depositions") == 1
    assert s.attempt_count == 0 and not s.last_error
    blob = str([e.details for e in AuditEvent.objects.filter(submission=s)]) + s.last_error
    assert TOKEN not in blob and INSTALL_TOKEN not in blob


def test_a_failure_is_recorded_once_and_asks_for_a_retry(app_env):
    s = make_published()
    gh = FakeGitHub(fail_token=True)
    handler = functools.partial(phycus_pr.run_phycus_step, opener=gh)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(phycus_pr, "run_phycus_step", handler)
        with pytest.raises(jobs.StepFailed):
            pipeline.phycus_step(s.pk)
    s.refresh_from_db()
    assert s.state == State.PUBLISHING and s.attempt_count == 1  # not 2
    assert INSTALL_TOKEN not in s.last_error and s.last_error
    assert AuditEvent.objects.filter(submission=s, action="step_failed").count() == 1


def test_the_handler_is_idempotent(app_env, monkeypatch):
    s, gh = make_published(), FakeGitHub()
    monkeypatch.setattr(
        phycus_pr, "run_phycus_step", functools.partial(phycus_pr.run_phycus_step, opener=gh)
    )
    assert phycus.open_pull_request(s) == phycus.open_pull_request(s)
    assert len(gh.prs) == 1
