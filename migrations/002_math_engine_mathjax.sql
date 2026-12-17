ALTER TABLE public.profiles DROP CONSTRAINT IF EXISTS chk_profiles_math_engine;

ALTER TABLE public.profiles
  ADD CONSTRAINT chk_profiles_math_engine
  CHECK (((math_engine)::text = ANY (ARRAY['katex'::text, 'mathjax'::text, 'mathoid'::text, 'svg'::text])));
