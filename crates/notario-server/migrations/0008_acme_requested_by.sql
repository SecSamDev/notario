-- ACME certificates used to record "acme-account-<id>" as requester; give them the same
-- readable name new issuances get: acme:<EAB key label | first contact | account>#<id>.
UPDATE certificates SET requested_by = 'acme:' || COALESCE(
    (SELECT NULLIF(k.label, '') FROM acme_accounts a JOIN acme_eab_keys k ON k.kid = a.eab_kid
      WHERE a.id = certificates.acme_account_id),
    (SELECT NULLIF(REPLACE(json_extract(a.contact, '$[0]'), 'mailto:', ''), '') FROM acme_accounts a
      WHERE a.id = certificates.acme_account_id),
    'account') || '#' || acme_account_id
WHERE source = 'acme' AND acme_account_id IS NOT NULL AND requested_by LIKE 'acme-account-%';
