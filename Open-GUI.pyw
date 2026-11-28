# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 SevenRescue contributors
"""Portable Explorer drop target when .pyw is associated with Python 3.14+."""
import sys
from rescue.interface import main
sys.argv.insert(1,'--gui')
main()
