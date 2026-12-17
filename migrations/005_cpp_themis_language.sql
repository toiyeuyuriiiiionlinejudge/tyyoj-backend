-- Additive schema & seed for C++ Themis (C++14) (`cpp_themis`) language support.

INSERT INTO public.languages (key, name, short_name, common_name, ace_mode)
VALUES ('cpp_themis', 'C++ Themis (C++14)', 'cpp_themis', 'C++14', 'c_cpp')
ON CONFLICT (key) DO UPDATE SET
    name = EXCLUDED.name,
    short_name = EXCLUDED.short_name,
    common_name = EXCLUDED.common_name,
    ace_mode = EXCLUDED.ace_mode;

ALTER TABLE public.problems
    ALTER COLUMN allowed_languages SET DEFAULT '{CPP14,cpp_themis,C11,PAS,PP,PY3,JAVA}'::text[];

-- Append cpp_themis to existing problems that explicitly permit C++ compilers.
UPDATE public.problems
SET allowed_languages = array_append(allowed_languages, 'cpp_themis')
WHERE cardinality(allowed_languages) > 0
  AND EXISTS (
      SELECT 1
      FROM unnest(allowed_languages) AS elem
      WHERE lower(elem) IN ('cpp', 'cpp14', 'cpp17', 'cpp20', 'cpp23', 'c++')
  )
  AND NOT EXISTS (
      SELECT 1
      FROM unnest(allowed_languages) AS elem
      WHERE lower(elem) = 'cpp_themis'
  );

-- Append cpp_themis to existing judges configured for C++ grading.
UPDATE public.judge_judge
SET languages = languages || '["cpp_themis"]'::jsonb
WHERE jsonb_typeof(languages) = 'array'
  AND EXISTS (
      SELECT 1
      FROM jsonb_array_elements_text(languages) AS elem
      WHERE lower(elem) IN ('cpp', 'cpp14', 'cpp17', 'cpp20', 'cpp23', 'c++')
  )
  AND NOT EXISTS (
      SELECT 1
      FROM jsonb_array_elements_text(languages) AS elem
      WHERE lower(elem) = 'cpp_themis'
  );
