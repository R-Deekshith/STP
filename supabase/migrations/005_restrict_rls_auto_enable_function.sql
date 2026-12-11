-- STP Migration 005: Keep the RLS event-trigger helper private.
-- PostgreSQL continues to invoke the registered event trigger; these grants
-- only prevent direct RPC execution by application-facing roles.

REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM anon;
REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM authenticated;
REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM service_role;
