# frozen_string_literal: true

module ::NdmLocalAccess
  HASH_PROVISIONING_REVIEW = 'Verify that the username secret was provisioned through a path that enforces its Common Criteria policy on this IOS release.'

  module_function

  # Importing an already-hashed secret can bypass every Common Criteria check except lifetime.
  def hashed_local_credentials?(config)
    accounts(config).values.any? { |user| user['credential_kind'] == 'secret' }
  end

  def accounts(config)
    users = {}
    config.sections(/\Ausername\s/).each do |account|
      _, name, *words = account.args
      user = users[name] ||= {}
      until words.empty?
        word = words.shift
        case word
        when 'common-criteria-policy', 'privilege', 'view', 'algorithm-type', 'access-class', 'callback-line', 'callback-rotary', 'callback-dialstring'
          user[word] = words.shift
        when 'one-time', 'nopassword', 'noescape', 'nohangup'
          user[word] = true
        when 'autocommand'
          break
        when 'password', 'secret'
          user['credential_kind'] = word
          user['credential_present'] = !words.empty?
          user['credential_issue'] = credential_issue("local account #{word}", words.join(' '), word == 'secret' ? %w[5 8 9] : %w[6 7])
          break
        end
      end
    end
    users
  end

  def policy_for(config, user)
    name = user['common-criteria-policy']
    config.section(/\Aaaa common-criteria policy #{Regexp.escape(name)}\z/) if name
  end

  def policy_minimum_issue(config, setting, minimum)
    return "aaa new-model is disabled. No Common Criteria policy enforces #{setting}." unless config.has_line?('aaa new-model')

    users = accounts(config)
    return "No local account is configured with a Common Criteria policy for #{setting}." if users.empty?

    policies = users.values.map { |user| policy_for(config, user) }
    config.sections(/\Aenable common-criteria-policy\s/).each do |credential|
      name = credential.args[2]
      policies << config.section(/\Aaaa common-criteria policy #{Regexp.escape(name)}\z/)
    end
    policies.each do |policy|
      return "A local or enable credential lacks a defined Common Criteria policy for #{setting}." unless policy

      name = policy.args[3]
      value = policy.value_of(setting)
      return "Policy #{name} lacks a numeric #{setting} setting. The minimum is #{minimum}." unless value&.match?(/\A\d+\z/)
      return "Policy #{name} sets #{setting} to #{value}. The minimum is #{minimum}." if value.to_i < minimum
    end
    nil
  end

  def login_methods(config)
    return [[]] unless config.has_line?('aaa new-model')

    console = config.sections(/\Aline (?:con|console)\s/)
    terminals = console + NdmAccess.active_vty(config)
    names = terminals.filter_map do |line|
      next if line.include?('no exec')
      next :bypass if line.include?(/\A(?:no login|login local)\z/)

      line.value_of('login authentication') || 'default'
    end
    names << 'default' if console.empty?
    if config.has_line?('ip http secure-server') || config.has_line?('ip http server')
      http = config.lines.grep(/\Aip http authentication aaa(?:\s|\z)/)
      selected = http.filter_map { |line| line[/\blogin-authentication\s+(\S+)/, 1] }.first
      names << (http.empty? ? :bypass : selected || 'default')
    end

    names.uniq.map do |name|
      name == :bypass ? [] : config.value_of("aaa authentication login #{name}").to_s.split
    end
  end

  def remote_then_local?(config, methods)
    return false if methods.include?('none')

    groups = config.sections(/\Aaaa group server (?:tacacs\+|radius)\s/).map { |s| s.args[4] }
    index = 0
    while methods[index] == 'group' && (groups + %w[radius tacacs+]).include?(methods[index + 1])
      index += 2
    end
    index > 0 && %w[local local-case].include?(methods[index]) && NdmCrypto.redundant_login?(config, methods, 1)
  end

  # IOS omits the default 10-minute EXEC and 180-second HTTP idle limits.
  def idle_limits(config)
    console = config.sections(/\Aline (?:con|console)\s/)
    limits = (console + NdmAccess.active_vty(config)).reject { |line| line.include?('no exec') }.map do |line|
      label = NdmAccess.line_label(line)
      value = line.value_of('exec-timeout')
      next [label, 600] unless value
      match = /\A(\d+)(?:\s+(\d+))?\z/.match(value)
      [label, match ? match[1].to_i * 60 + match[2].to_i : 0]
    end
    limits << ['default console', 600] if console.empty?
    if config.has_line?('ip http secure-server') || config.has_line?('ip http server')
      timeout = config.value_of('ip http timeout-policy')
      limits << ['web management', timeout ? timeout[/\bidle\s+(\d+)\b/, 1].to_i : 180]
    end
    limits
  end

  def credential_issues(config)
    issues = []
    issues << 'Password encryption is disabled.' unless config.has_line?('service password-encryption')
    issues.concat(accounts(config).values.filter_map { |user| user['credential_issue'] })
    enable_secret = false
    config.lines.grep(/\Aenable\s/i).each do |line|
      credential = /\Aenable\s+(?:common-criteria-policy\s+\S+\s+)?(?:algorithm-type\s+\S+\s+)?(secret|password)\s+(?:level\s+(\d+)\s+)?(.+)\z/i.match(line)
      next unless credential

      kind, level, value = credential.captures
      enable_secret = true if kind == 'secret' && (level.nil? || level == '15')
      issue = credential_issue("enable #{kind}", value, kind == 'secret' ? %w[5 8 9] : %w[6 7])
      issues << issue if issue
    end
    issues << 'The privileged EXEC enable secret is missing.' unless enable_secret
    config.sections(/\Aline\s/).flat_map(&:lines).grep(/\Apassword(?:\s|\z)/).each do |line|
      issue = credential_issue('line password', line.delete_prefix('password').strip, %w[6 7])
      issues << issue if issue
    end
    stored = []
    config.lines.each do |line|
      case line
      when /\Aip ftp password\s+(.+)\z/
        stored << ['FTP client password', Regexp.last_match(1)]
      when /\Aip http client password\s+(.+)\z/
        stored << ['HTTP client password', Regexp.last_match(1)]
      when /\A(?:radius|tacacs)-server (?:host\s+.+?\s+)?key\s+(.+)\z/
        stored << ['AAA server key', Regexp.last_match(1)]
      end
    end
    config.sections(/\A(?:radius|tacacs) server\s/).each do |server|
      server.lines.grep(/\Akey\s/).each { |key| stored << ['AAA server key', key.delete_prefix('key ')] }
    end
    config.sections(/\Aaaa group server (?:radius|tacacs\+)\s/).each do |group|
      group.lines.each do |line|
        key = line[/\Aserver-private\s+.+?\s+key\s+(.+)\z/, 1]
        stored << ['AAA server key', key] if key
      end
    end
    stored.each do |category, value|
      issue = credential_issue(category, value, %w[6 7])
      issues << issue if issue
    end
    issues.uniq
  end

  def credential_issue(category, value, allowed)
    type, payload = value.split(/\s+/, 2)
    return if allowed.include?(type) && !payload.to_s.empty?

    label = type.to_s.match?(/\A\d\z/) ? "type #{type}" : 'untyped'
    "#{category} uses a missing or unprotected representation (#{label})."
  end
end
