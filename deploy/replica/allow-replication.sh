#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Runs once, when the primary's data directory is created: lets a replica connect for replication.
echo "host replication all all scram-sha-256" >> "$PGDATA/pg_hba.conf"
