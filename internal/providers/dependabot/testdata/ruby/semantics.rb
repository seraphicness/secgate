# ruby_semantics.rb <tree dir> <out dir>: records how the Ruby functions that dependabot-core v0.409.0 calls behave.
# Nothing downloaded is executed: only Ruby's own File.fnmatch?, Dir.glob and YAML.safe_load are called, with the
# flags the source uses (common/lib/dependabot/file_filtering.rb, updater/lib/dependabot/file_fetcher_command.rb,
# common/lib/dependabot/config/file.rb).
require "yaml"
require "json"
require "fileutils"
tree, out = ARGV
FileUtils.rm_rf(tree); FileUtils.mkdir_p(tree)
%w(a/b/c lib-x lib-y/z .hidden/in libs/one libs/two/deep a/.dot).each { |d| FileUtils.mkdir_p(File.join(tree, d)) }
%w(a/file.txt top.txt libs/one/f).each { |f| File.write(File.join(tree, f), "x") }

globs = ["*", "**", "**/*", "**/", "lib-*", "libs/*", "libs/**", "libs/**/*", "a/*/c", "a/**/c", "**/c", ".", "./a", "a/",
         "a/.", "*/", "?", "a/?", "{a,libs}/*", "[al]*", "./**/*", "a//b", "lib-*/", "**/*/", "a/**", "**/b/**", "a/b", "nope/*",
         "*/*", ".*", "**/.*", "a/**/*", "libs/t*", "**/deep", "lib-?"]
rng = Random.new(20261221)
gtoks = ["*", "**", "a", "b", "c", "lib-*", "l*", "?", ".*", "libs", "one", "two", "*e", "deep", ".hidden", "in"]
globs += ["a/**/", "**/b/", "*/b", "**/*/c", "a*/**", ".hidden/*", "**/in", "l*/**/*", "**/**", "**/**/*", "*/**/*", "a/**/**/c"]
300.times { globs << Array.new(1 + rng.rand(3)) { gtoks[rng.rand(gtoks.size)] }.join("/") + (rng.rand(6) == 0 ? "/" : "") }
globs.uniq!
File.open(File.join(out, "dirglob.tsv"), "wb") do |f|
  Dir.chdir(tree) do
    f.write("#tree\t" + Dir.glob("**/", File::FNM_DOTMATCH).sort.join(" ") + "\n")
    globs.each do |g|
      dirs = Dir.glob(g, File::FNM_DOTMATCH).select { |d| File.directory?(d) }.sort
      f.write([g, dirs.join(" ")].join("\t") + "\n")
    end
  end
end

pats = ["src/*", "*.lock", "test/**", "config/settings.yml", "**/*.md", "docs/*.json", "hidden/.*", "src/test/assets", "vendor/**",
        "src/*.js", "*", "**", "**/*", "*/*", "a/**/b", "**/b", "a*", "*b", "a?c", "?", ".*", "*.json", "src/**/x.js", "**/", "a/",
        "/a/b", "./a/b", "a/*/c", "pkg/*/package.json", "**/package.json", "package.json", "*/package.json", "a/**", "s*c/x", "x/**/y/**/z"]
paths = ["src/main.rb", "src/utils/helper.rb", "Gemfile.lock", "sub/foo.lock", "test/foo.rb", "test/bar/baz.rb", "config/settings.yml",
         "README.md", "docs/guide.md", "any/depth/file.md", "docs/foo.json", "docs/a/foo.json", "hidden/.env", "src/test/assets/x.json",
         "vendor/a/b.rb", "src/app.js", "a", "a/b", "a/x/b", "a/x/y/b", "b", "abc", "a/c", "a.c", ".hidden", ".hidden/x", "x/.hidden",
         "package.json", "pkg/one/package.json", "pkg/one/two/package.json", "a/b/c", "src/x.js", "src/a/x.js", "src/a/b/x.js", "x/y/z",
         "x/1/y/2/z", "sxc/x", "s/c/x", ".a/b", "a/.b"]
flags = { "A" => File::FNM_EXTGLOB, "B" => File::FNM_EXTGLOB | File::FNM_PATHNAME,
          "C" => File::FNM_EXTGLOB | File::FNM_PATHNAME | File::FNM_DOTMATCH, "D" => File::FNM_PATHNAME }
File.open(File.join(out, "fnmatch.tsv"), "wb") do |f|
  pats.each do |p|
    paths.each do |s|
      f.write([p, s, *flags.values.map { |fl| File.fnmatch?(p, s, fl) ? "1" : "0" }].join("\t") + "\n")
    end
  end
  # Pairs made by chance, half of them paths derived from the pattern so that enough of them match.
  ptoks = ["a", "b", "c", ".", "/", "*", "?", "**/", "**", "ab", ".a"]
  stoks = ["a", "b", "c", ".", "/", "ab", ".a"]
  3000.times do
    p = Array.new(1 + rng.rand(6)) { ptoks[rng.rand(ptoks.size)] }.join
    derived = p.gsub("**/") { ["", "a/", "a/b/", ".a/"][rng.rand(4)] }.gsub("*") { ["", "a", "ab", ".a", "a/b"][rng.rand(5)] }.gsub("?") { ["a", "b", ".", "/"][rng.rand(4)] }
    random = Array.new(1 + rng.rand(6)) { stoks[rng.rand(stoks.size)] }.join
    [derived, random].each do |s|
      next if s.empty?
      f.write([p, s, *flags.values.map { |fl| File.fnmatch?(p, s, fl) ? "1" : "0" }].join("\t") + "\n")
    end
  end
end

yamls = {
  "plain" => "version: 2\nupdates: []\n",
  "duplicate-key" => "version: 2\nversion: 3\nupdates: []\n",
  "alias" => "version: 2\nupdates:\n  - &a {package-ecosystem: npm}\n  - *a\n",
  "merge" => "version: 2\nx: &d {directory: /}\nupdates:\n  - <<: *d\n    package-ecosystem: npm\n",
  "bom" => "\uFEFFversion: 2\nupdates: []\n",
  "two-docs" => "version: 2\nupdates: []\n---\nversion: 3\n",
  "tab-indent" => "version: 2\nupdates:\n\t- a\n",
  "float-version" => "version: 2.0\nupdates: []\n",
  "string-version" => "version: \"2\"\nupdates: []\n",
  "empty" => "",
  "comment-only" => "# nothing\n",
  "list-top" => "- a\n",
  "yes-key" => "version: 2\nupdates:\n  - vendor: yes\n    open-pull-requests-limit: 0x0\n    directory: 010\n",
  "date" => "version: 2\nupdates:\n  - d: 2024-01-01\n",
  "symbol" => "version: 2\nupdates:\n  - d: :sym\n",
  "anchor-only" => "version: 2\nupdates: &u []\n",
  "duplicate-nested" => "version: 2\nupdates:\n  - directory: /a\n    directory: /b\n",
  "crlf" => "version: 2\r\nupdates: []\r\n",
  "updates-null" => "version: 2\nupdates:\n",
  "version-null" => "version:\nupdates: []\n",
  "no-key" => "version: 2\nupdates:\n  - target-branch: no\n    directory: 1.0\n",
}
File.open(File.join(out, "yaml.tsv"), "wb") do |f|
  yamls.each do |name, text|
    res = begin
      v = YAML.safe_load(text, symbolize_names: true)
      "ok " + v.inspect
    rescue Exception => e
      "error " + e.class.to_s + ": " + e.message.lines.first.to_s.strip
    end
    f.write([name, [text].pack("m0"), res].join("\t") + "\n")
  end
end
puts RUBY_VERSION, Psych::VERSION
