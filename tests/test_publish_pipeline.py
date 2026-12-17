"""Coordinated publication (issue #36) and reconciliation (issue #37). Zenodo is the in-memory
fake from test_zenodo_archival; nothing here reaches the network."""

import io
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.utils import timezone

from accounts import zenodo as connections
from accounts.models import Profile
from submissions import archival, jobs, pipeline, reconcile, services
from submissions.models import Submission
from submissions.states import State
from tests.factories import curator_of
from tests.test_zenodo_archival import (
    KEY1,
    TOKEN,
    FakeZenodo,
    fake_fetch,
    make_authorized,
    researcher,
)

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def keys(settings):
    settings.CREDENTIAL_KEYS = f"k1:{KEY1}"
    settings.ZENODO_TARGET = "sandbox"


@pytest.fixture
def owner():
    user = get_user_model().objects.create_user("owner")
    Profile.objects.create(user=user, orcid="0000-0002-1825-0097", display_name="Ada Owner")
    return user


@pytest.fixture
def calls(monkeypatch):
    """Record jobs.enqueue calls instead of running them."""
    seen = []
    monkeypatch.setattr(jobs, "enqueue", lambda step, pk, **kw: seen.append((step, pk)))
    return seen


@pytest.fixture
def curator():
    return get_user_model().objects.create_user("curator")


def ready(owner):
    s = make_authorized(owner, State.READY_FOR_REVIEW)
    s.clear_authorization()
    s.save()
    return s


def run_authorize(s, owner):
    return services.authorize(s, researcher(owner), license="CC0-1.0", request_id="r")


def run_approve(s, curator):
    return services.approve(s, curator_of(curator))


@pytest.mark.parametrize("researcher_first", [True, False])
def test_archive_is_enqueued_only_when_both_sides_are_done(
    owner, curator, calls, researcher_first, django_capture_on_commit_callbacks
):
    s = ready(owner)
    first, second = (
        (lambda x: run_authorize(x, owner), lambda x: run_approve(x, curator))
        if researcher_first
        else (lambda x: run_approve(x, curator), lambda x: run_authorize(x, owner))
    )
    with django_capture_on_commit_callbacks(execute=True):
        s = first(s)
    assert s.state == State.READY_FOR_REVIEW and calls == []
    with django_capture_on_commit_callbacks(execute=True):
        s = second(s)
    assert s.state == State.AUTHORIZED and calls == [("archive", s.pk)]


def run_with(fake, monkeypatch):
    real_archive, real_publish = archival.archive, archival.publish_record
    monkeypatch.setattr(
        archival, "archive", lambda s, **kw: real_archive(s, fetch=fake_fetch, opener=fake, **kw)
    )
    monkeypatch.setattr(
        archival,
        "publish_record",
        lambda s, **kw: real_publish(s, fetch=fake_fetch, opener=fake, **kw),
    )


def test_archive_then_publish_then_wait_for_phycus(owner, calls, monkeypatch):
    connections.connect(owner, researcher(owner), TOKEN)
    run_with(FakeZenodo(), monkeypatch)
    monkeypatch.setattr(pipeline, "phycus_handler", lambda: None)
    s = make_authorized(owner)
    jobs.archive_step(s.pk)
    assert calls == [("publish", s.pk)]
    jobs.publish_step(s.pk)
    s.refresh_from_db()
    assert s.state == State.PUBLISHING and calls == [("publish", s.pk)]  # no PHYCUS step yet
    st = pipeline.status(s)
    assert st["stage"] == "awaiting_phycus" and "not installed" in st["label"]


def test_phycus_step_is_enqueued_when_a_handler_exists(owner, calls, monkeypatch):
    connections.connect(owner, researcher(owner), TOKEN)
    run_with(FakeZenodo(), monkeypatch)
    monkeypatch.setattr(pipeline, "phycus_handler", lambda: object())
    s = make_authorized(owner)
    jobs.archive_step(s.pk)
    jobs.publish_step(s.pk)
    assert calls[-1] == ("phycus_pr", s.pk)


def published_on_zenodo(owner, monkeypatch):
    connections.connect(owner, researcher(owner), TOKEN)
    fake = FakeZenodo()
    run_with(fake, monkeypatch)
    monkeypatch.setattr(pipeline, "phycus_handler", lambda: None)  # stop after Zenodo
    s = make_authorized(owner)
    jobs.archive_step(s.pk)
    jobs.publish_step(s.pk)
    return Submission.objects.get(pk=s.pk), fake


def test_on_published_requires_zenodo_and_is_idempotent(owner, monkeypatch):
    s = make_authorized(owner, State.PUBLISHING)
    with pytest.raises(services.GuardFailed):
        pipeline.on_published(s, "https://github.com/x/y/pull/1")
    s, _ = published_on_zenodo(owner, monkeypatch)
    with pytest.raises(services.GuardFailed):
        pipeline.on_published(s, "")
    s = pipeline.on_published(s, "https://github.com/x/y/pull/1")
    assert s.state == State.PUBLISHED
    assert s.step_progress["phycus_pr"] == {"url": "https://github.com/x/y/pull/1"}
    assert pipeline.on_published(s, "https://other").state == State.PUBLISHED


def test_phycus_step_publishes_through_the_handler_and_records_failures(owner, monkeypatch):
    s, _ = published_on_zenodo(owner, monkeypatch)
    monkeypatch.setattr(
        pipeline, "phycus_handler", lambda: lambda sub, request_id="": "https://gh/pr/2"
    )
    pipeline.phycus_step(s.pk)
    assert Submission.objects.get(pk=s.pk).state == State.PUBLISHED


def test_phycus_step_failure_keeps_publishing_and_asks_for_retry(owner, monkeypatch):
    s, _ = published_on_zenodo(owner, monkeypatch)

    def boom(sub, request_id=""):
        raise pipeline.PhycusStepError("branch protection")

    monkeypatch.setattr(pipeline, "phycus_handler", lambda: boom)
    with pytest.raises(jobs.StepFailed):
        pipeline.phycus_step(s.pk)
    s.refresh_from_db()
    assert s.state == State.PUBLISHING and s.last_error == "branch protection"
    assert pipeline.status(s)["stage"] == "awaiting_phycus"


@pytest.mark.parametrize(
    ("state", "step"),
    [
        (State.VALIDATING, "validate"),
        (State.AUTHORIZED, "archive"),
        (State.ARCHIVING, "archive"),
        (State.ARCHIVED, "publish"),
        (State.PUBLISHING, "publish"),
    ],
)
def test_curator_retry_re_enqueues_the_failed_step(
    owner, curator, calls, state, step, django_capture_on_commit_callbacks
):
    s = make_authorized(owner, state)
    s.last_error = "zenodo down"
    s.save()
    with django_capture_on_commit_callbacks(execute=True):
        services.retry_step(s, curator_of(curator))
    assert calls == [(step, s.pk)]


# --- reconciliation ---


def test_reconcile_fixes_a_publish_that_was_not_recorded(owner, monkeypatch, calls):
    s, fake = published_on_zenodo(owner, monkeypatch)
    z = dict(s.step_progress["zenodo"])
    for k in ("published", "doi", "record_id"):
        z.pop(k)
    Submission.objects.filter(pk=s.pk).update(step_progress={"zenodo": z})
    publish_calls = fake.count("POST", "/deposit/depositions/1/actions/publish")

    [f] = reconcile.reconcile(opener=fake)  # dry run
    assert f.kind == "published_remotely" and not f.fixed
    assert "published" not in Submission.objects.get(pk=s.pk).step_progress["zenodo"]

    [f] = reconcile.reconcile(apply=True, opener=fake)
    assert f.fixed
    s.refresh_from_db()
    assert s.step_progress["zenodo"]["doi"] == "10.5072/zenodo.1" and s.state == State.PUBLISHING
    assert fake.count("POST", "/deposit/depositions/1/actions/publish") == publish_calls


def test_reconcile_reports_what_it_cannot_fix(owner, monkeypatch):
    s, fake = published_on_zenodo(owner, monkeypatch)
    fake.dep["submitted"] = False
    assert [f.kind for f in reconcile.reconcile(apply=True, opener=fake)] == [
        "published_locally_only"
    ]
    fake.dep["submitted"], fake.dep["doi"] = True, "10.5072/zenodo.9"
    assert [f.kind for f in reconcile.reconcile(apply=True, opener=fake)] == ["doi_mismatch"]
    assert Submission.objects.get(pk=s.pk).step_progress["zenodo"]["doi"] == "10.5072/zenodo.1"


def test_reconcile_re_enqueues_a_stalled_step_and_skips_unconnected_owners(
    owner, monkeypatch, calls
):
    s, fake = published_on_zenodo(owner, monkeypatch)
    monkeypatch.setattr(pipeline, "phycus_handler", lambda: object())
    Submission.objects.filter(pk=s.pk).update(updated_at=timezone.now() - timedelta(hours=3))
    [f] = reconcile.reconcile(apply=True, opener=fake)
    assert f.kind == "stalled" and f.fixed and calls[-1] == ("phycus_pr", s.pk)
    connections.disconnect(owner, researcher(owner))
    assert [f.kind for f in reconcile.reconcile(opener=fake)] == ["unchecked"]


def test_command_is_a_dry_run_by_default(owner, monkeypatch):
    s, fake = published_on_zenodo(owner, monkeypatch)
    out = io.StringIO()
    monkeypatch.setattr(reconcile, "fetch_deposition", lambda *a, **k: None)
    call_command("reconcile_publications", stdout=out)
    assert "deposition_missing" in out.getvalue() and "(dry run)" in out.getvalue()


def test_nightly_reconcile_reports_once_and_changes_nothing(owner, monkeypatch, caplog):
    s, fake = published_on_zenodo(owner, monkeypatch)
    fake.dep["submitted"], fake.dep["doi"] = True, "10.5072/zenodo.9"  # a DOI mismatch
    real = reconcile.reconcile
    modes = []
    monkeypatch.setattr(
        reconcile,
        "reconcile",
        lambda **kw: modes.append(kw.get("apply")) or real(opener=fake, **kw),
    )
    before = Submission.objects.get(pk=s.pk)
    with caplog.at_level("INFO", logger="submissions.jobs"):
        assert jobs.reconcile_step() == 1
    assert modes == [False]  # report only
    events = s.audit_events.filter(action="reconcile_mismatch")
    assert [e.details["kind"] for e in events] == ["doi_mismatch"]
    assert "1 finding(s), 1 new" in caplog.text and TOKEN not in caplog.text
    after = Submission.objects.get(pk=s.pk)
    assert (after.state, after.step_progress) == (before.state, before.step_progress)
    jobs.reconcile_step()  # the same mismatch the next night is not recorded again
    assert events.count() == 1
