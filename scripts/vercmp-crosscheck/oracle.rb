# SPDX-License-Identifier: AGPL-3.0-or-later
# Reference RubyGems version oracle using Ruby's Gem::Version for scripts/vercmp-crosscheck.

require "json"

STRICT_VERSION_RE = /\A#{Gem::Version::VERSION_PATTERN}\z/

def valid_version?(s)
  return false unless s.is_a?(String) && !s.empty?
  STRICT_VERSION_RE.match?(s)
end

def cmp_version(a, b)
  Gem::Version.new(a) <=> Gem::Version.new(b)
end

def eval_contains(set, v)
  return "T" if set["All"]
  return "E" unless valid_version?(v)

  had_err = false
  (set["Exact"] || []).each do |ex|
    unless valid_version?(ex)
      had_err = true
      next
    end
    return "T" if cmp_version(v, ex) == 0
  end

  (set["Ranges"] || []).each do |rg|
    intro = rg["Introduced"] || ""
    fixed = rg["Fixed"] || ""
    last = rg["LastAffected"] || ""
    if !fixed.empty? && !last.empty?
      had_err = true
      next
    end
    unknown = false
    outside = false
    unless intro.empty?
      if !valid_version?(intro)
        unknown = true
      elsif cmp_version(v, intro) < 0
        outside = true
      end
    end
    if !outside && !fixed.empty?
      if !valid_version?(fixed)
        unknown = true
      elsif cmp_version(v, fixed) >= 0
        outside = true
      end
    end
    if !outside && !last.empty?
      if !valid_version?(last)
        unknown = true
      elsif cmp_version(v, last) > 0
        outside = true
      end
    end
    next if outside
    if unknown
      had_err = true
      next
    end
    return "T"
  end

  had_err ? "E" : "F"
end

req = JSON.parse($stdin.read)
res = {
  "rubygems" => Gem::VERSION,
  "ruby" => RUBY_VERSION,
}

case req["op"]
when "valid"
  res["valid"] = req["versions"].map { |v| valid_version?(v) }
when "order"
  items = req["versions"].each_with_index.map { |v, i| [i, v, Gem::Version.new(v)] }
  items.sort! { |a, b| a[2] <=> b[2] }
  ranks = Array.new(req["versions"].length, 0)
  rank = 0
  items.each_with_index do |it, pos|
    rank += 1 if pos > 0 && (items[pos - 1][2] <=> it[2]) != 0
    ranks[it[0]] = rank
  end
  res["ranks"] = ranks
when "sort"
  res["lists"] = req["lists"].map { |list| list.sort { |a, b| cmp_version(a, b) } }
when "contains"
  res["answers"] = req["jobs"].map do |j|
    j["versions"].map { |v| eval_contains(j["set"], v) }.join
  end
else
  warn "unknown op #{req["op"].inspect}"
  exit 1
end

$stdout.write(JSON.generate(res) + "\n")
