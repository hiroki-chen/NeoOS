#!/usr/bin/env python3
"""Legacy setup entry point. Use cargo xtask setup from the repository root."""
import os
import sys

os.chdir(os.path.dirname(os.path.abspath(__file__)))
os.execvp("cargo", ["cargo", "xtask", "setup", *sys.argv[1:]])
