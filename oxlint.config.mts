import {defineConfig} from 'oxlint';

export default defineConfig({
	categories: {
		correctness: 'warn',
	},
	plugins: ['typescript', 'unicorn', 'oxc', 'import', 'promise'],
	options: {
		typeAware: true,
		typeCheck: true,
	},
	rules: {
		'default-case': 'off',
		'eslint/no-inline-comments': 'off',
		'eslint/one-var': 'off',
		'eslint/sort-imports': 'off', // Disabled because import sorting is handled by oxfmt
		'func-style': ['error', 'declaration', {allowTypeAnnotation: true}],
		'import/default': 'off',
		'import/group-exports': 'off',
		'import/no-default-export': 'off',
		'import/no-named-export': 'off',
		'no-magic-numbers': 'off',
		'no-undefined': 'off',
		'no-unnecessary-type-parameters': 'off',
		'prefer-named-capture-group': 'off',
		'sort-keys': 'off',
		'unicorn/filename-case': 'off',
		'unicorn/no-array-reduce': 'off',
		'unicorn/no-array-reverse': 'off',
		'unicorn/no-null': 'off',
		'unicorn/prefer-spread': 'off',
		'unicorn/switch-case-braces': 'off',
	},
	overrides: [
		{
			files: ['**/*.test.ts', '**/*.test-d.ts'],
			rules: {
				'import/no-relative-parent-imports': 'off',
				'no-inferrable-types': 'off',
				'no-useless-undefined': 'off',
				'typescript/no-explicit-any': 'off',
			},
		},
	],
});
