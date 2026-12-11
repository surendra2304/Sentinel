"""Sentinel agent package.

FRG-045: makes ``Sentinel.tests`` a distinct pytest package so
``Sentinel/tests/conftest.py`` imports as ``Sentinel.tests.conftest`` instead of
colliding with the other agents' ``tests.conftest`` in a full-repo run.
"""
