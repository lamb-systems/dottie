ALTER TABLE vault_selections ADD COLUMN alias TEXT;
ALTER TABLE vault_selections ADD COLUMN account_did TEXT;
CREATE UNIQUE INDEX vault_selections_account_alias
    ON vault_selections(account_did, alias) WHERE alias IS NOT NULL;
