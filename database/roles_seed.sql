-- Default roles for IT Suite (users.role_id -> roles.role_id).
-- Run if Invite user fails with FK users_ibfk_1 and only Admin exists.
INSERT INTO roles (role_name)
SELECT 'Staff'
WHERE NOT EXISTS (SELECT 1 FROM roles WHERE role_name = 'Staff' LIMIT 1);
