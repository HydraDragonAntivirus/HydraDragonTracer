#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HydraDragon Tracer Logger
Standalone logging configuration for the tracer application
"""

import os
import sys
from logly import logger

# Determine script directory
script_dir = os.path.dirname(os.path.abspath(__file__))

# Create log directory
log_directory = os.path.join(script_dir, "logs")
os.makedirs(log_directory, exist_ok=True)

# Log file path
application_log_file = os.path.join(log_directory, "hydra_tracer.log")

# -------------------------------
# Logger configuration
# -------------------------------

try:
    # Add file sink with rotation
    logger.add(
        application_log_file,
        rotation="daily",
        retention=7,
        date_enabled=True,
        async_write=True,
    )

    # Configure logging style
    logger.configure(
        level="DEBUG",
        color=True,
        show_time=True,
        json=False,
    )

    logger.info("HydraDragon Tracer logger initialized (console + file sinks)")

except Exception as e:
    # Fallback: simple console output if Logly misbehaves
    print(f"[LoggerInitError] {e}", file=sys.stderr)
