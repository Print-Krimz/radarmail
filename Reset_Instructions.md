# RadarMail: Local Database Setup & Migration Guide

This guide outlines the steps to export the containerized PostgreSQL database (`radarmail-db-1`) and import it into a local Windows PostgreSQL installation. It also includes troubleshooting steps for resetting local PostgreSQL credentials.

---

## Part 1: Resetting Local PostgreSQL Password (Troubleshooting)
*If you already know your local `postgres` superuser password, skip to Part 2.*

PostgreSQL encrypts passwords, so forgotten passwords must be overwritten by temporarily bypassing authentication.

### 1. Update Authentication Rules
1. Navigate to your PostgreSQL data directory: `C:\Program Files\PostgreSQL\18\data\`
2. Open `pg_hba.conf` as an Administrator.
3. Scroll to the bottom and change the `METHOD` for local connections from `scram-sha-256` (or `md5`) to `trust`.
4. Save the file.

### 2. Restart the PostgreSQL Service
1. Open the Windows **Services** application.
2. Locate `postgresql-x64-18`, right-click, and select **Restart**.

### 3. Set a New Password
1. Open Command Prompt or PowerShell and access the database using the absolute path:
   ```cmd
   "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres

