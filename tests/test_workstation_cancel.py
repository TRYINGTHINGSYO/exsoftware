"""Regression checks for per-request cancellation and cleanup."""

import asyncio
import subprocess

import pytest
from fastapi import HTTPException

from exsoftware import api
from exsoftware.isolate import runner
from exsoftware.isolate.control import Cancelled, checkpoint, current


def test_cancel_scoped_to_matching_job():
    with pytest.raises(HTTPException) as exc:
        with api.review_job("first"):
            with pytest.raises(HTTPException) as wrong:
                asyncio.run(api.cancel_review("other"))
            assert wrong.value.status_code == 404
            with pytest.raises(HTTPException) as conflict:
                with api.review_job("next"):
                    pytest.fail("concurrent job started")
            assert conflict.value.status_code == 429
            checkpoint("Indexing")
            assert api.resources()["stage"] == "Indexing"
            assert asyncio.run(api.cancel_review("first")) == {"requested": True}
            checkpoint("Saving", commit=True)
    assert exc.value.status_code == 409 and "Cancelled" in exc.value.detail
    assert current.get() is None and api.active_review is None


def test_atomic_save_boundary():
    with api.review_job("save"):
        checkpoint("Committing", commit=True)
        with pytest.raises(HTTPException) as error:
            asyncio.run(api.cancel_review("save"))
        assert error.value.status_code == 409
        assert not current.get().stop.is_set()


def test_interrupt_wait_does_not_extend_deadline():
    class Child:
        def wait(self, timeout):
            assert 0 < timeout <= 0.05
            current.get().cancel()
            raise subprocess.TimeoutExpired("worker", timeout)

    with api.review_job("child"):
        assert runner._wait_for_worker(Child(), 30) is None
        with pytest.raises(Cancelled):
            checkpoint()
    with api.review_job("other"):
        assert runner._wait_for_worker(Child(), 0) is None
        assert not current.get().stop.is_set()
