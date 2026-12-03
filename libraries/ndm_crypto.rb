# frozen_string_literal: true

require 'date'
require 'ipaddr'

module ::NdmCrypto
  module_function

  def endpoint(value)
    IPAddr.new(value).to_s
  rescue IPAddr::InvalidAddressError
    value.downcase.delete_suffix('.')
  end

  def ntp_sources(lines)
    lines.filter_map do |line|
      match = line.match(/\Antp (?:server|peer) (?:vrf \S+ )?(?:ip(?:v4|v6) )?(\S+)(.*)\z/)
      [endpoint(match[1]), match[2][/\bkey (\d+)\b/, 1]] if match
    end
  end

  def ntp_authentication_issue(lines, approved)
    return 'Global NTP authentication is disabled.' unless lines.include?('ntp authenticate')

    definitions = lines.filter_map do |line|
      match = line.match(/\Antp authentication-key (\d+) (\S+) \S+/)
      match[1] if match && approved.include?(match[2])
    end
    trusted_ranges = lines.filter_map do |line|
      match = line.match(/\Antp trusted-key (\d+)(?:\s*-\s*(\d+))?\z/)
      (match[1].to_i..(match[2] || match[1]).to_i) if match
    end
    sources = ntp_sources(lines)
    return 'No NTP servers or peers are configured.' if sources.empty?

    sources.each_with_index do |(_host, key), index|
      return "NTP source #{index + 1} has no assigned key." unless key
      return "NTP source #{index + 1} has no key definition with an approved algorithm." unless definitions.include?(key)
      return "NTP source #{index + 1} uses a key outside the trusted key range." unless trusted_ranges.any? { |range| range.cover?(key.to_i) }
    end
    nil
  end

  def syslog_destinations(lines)
    return [] if lines.include?('no logging on') || lines.include?('no logging trap')

    lines.filter_map do |line|
      current = line.match(/\Alogging (?:ipv6 )?host (?:vrf \S+ )?(?:ipv6 )?(\S+)/)
      legacy = line.match(/\Alogging ([\da-f:.]+)\z/i)
      endpoint((current || legacy)[1]) if current || legacy
    end.uniq
  end

  def snmp_issue(lines, output, property, approved)
    return 'An SNMPv1/v2c community is configured.' if lines.any? { |line| line.start_with?('snmp-server community ') }

    modes = property == :privacy ? %w[priv] : %w[auth priv]
    groups = lines.grep(/\Asnmp-server group /)
    return 'No SNMPv3 group is configured.' if groups.empty?
    groups.each_with_index do |line, index|
      return "SNMP group #{index + 1} does not use SNMPv3 with #{modes.join(' or ')} security." unless line.split[3] == 'v3' && modes.include?(line.split[4])
    end

    group_names = groups.map { |line| line.split[2] }
    label = property == :privacy ? 'Privacy Protocol' : 'Authentication Protocol'
    records = output.split(/(?=^[ \t]*User name:)/i).select { |block| block.match?(/^[ \t]*User name:/i) }
    return 'No SNMPv3 users were found.' if output.strip.empty?
    raise 'Unrecognized SNMP user inventory' if records.empty?

    usernames = []
    records.each_with_index do |block, index|
      state = block[/^\s*storage-type:[ \t]*\S+[ \t]+(\S+)/i, 1]
      raise 'Incomplete SNMP user status evidence' unless state
      next unless state.casecmp('active').zero?

      name = block[/^\s*User name:\s*(\S+)/i, 1]
      group = block[/^\s*Group-name:\s*(\S+)/i, 1]
      algorithm = block[/^\s*#{label}:[ \t]*([^\r\n]+)/i, 1]
      raise 'Incomplete SNMP user evidence' unless name && group && algorithm

      return "SNMPv3 user record #{index + 1} references an undefined group." unless group_names.include?(group)
      return "SNMPv3 user record #{index + 1} uses an unapproved #{property} protocol." unless approved.include?(algorithm.strip.upcase.delete('- '))

      usernames << name
    end
    return 'No active SNMPv3 users were found.' if usernames.empty?

    lines.grep(/\Asnmp-server host /).each_with_index do |line, index|
      target = line.match(/\bversion 3 (auth|priv) (\S+)/)
      return "SNMP notification host #{index + 1} does not use SNMPv3 with #{modes.join(' or ')} security." unless target && modes.include?(target[1])
      return "SNMP notification host #{index + 1} references an unknown or inactive user." unless usernames.include?(target[2])
    end
    nil
  end

  def ssh_algorithms(evidence, setting)
    config = evidence.config
    version = config.value_of('ip ssh version')
    algorithms = config.value_of("ip ssh server algorithm #{setting}")
    # The running configuration can omit effective defaults. Add/remove lists also need the operational result.
    return [version == '2', algorithms.split] if version && algorithms && !algorithms.match?(/(?:\A|\s)[+-]/)

    output = evidence.show('show ip ssh')
    return [false, []] if output.match?(/^SSH Disabled/i)

    enabled = output.match(/^SSH Enabled\s*[-:]?\s*version\s+(\d+(?:\.\d+)?)/i)
    label = setting == 'mac' ? 'MAC' : 'Encryption'
    lines = output.lines.map(&:chomp)
    index = lines.index { |line| line.match?(/\A#{label} Algorithms\s*:/i) }
    raise 'Incomplete effective SSH configuration evidence' unless enabled && index

    field = lines[index].split(':', 2).last.strip
    lines.drop(index + 1).take_while { |line| line.match?(/\A\s+[\w@.,+ -]+\z/) }.each { |line| field += " #{line.strip}" }
    raise 'Incomplete SSH algorithm list' if field.empty? || field.end_with?(',')

    [enabled[1].match?(/\A2(?:\.0)?\z/), field.split(/[\s,]+/)]
  end

  def device_identity(evidence)
    device = evidence.device
    model = device.model
    if model.to_s.empty?
      inventory = evidence.show('show inventory')
      pairs = inventory.scan(/^NAME:\s*"([^"]+)",\s*DESCR:\s*"([^"]+)"\s*\n\s*PID:\s*([^,\s]+)/i)
      chassis = pairs.select { |name, description, _pid| name.match?(/\A(?:chassis|switch(?: \d+)?|[1-9]\d*)\z/i) || description.match?(/\bchassis\b/i) }
      models = chassis.map(&:last).uniq
      model = models.first if models.length == 1
    end
    raise 'Could not establish switch model and IOS release' if model.to_s.empty? || device.version.to_s.empty?

    [model, device.version]
  end

  def validation_record(evidence, records, service)
    return if records.empty?

    model, version = device_identity(evidence)
    records.find do |r|
      r['model'] == model && r['version'] == version && !r['certificate'].to_s.strip.empty? && Array(r['services']).include?(service)
    end
  end

  def release_support(records, model, version, today = Date.today)
    decisions = records.filter_map do |r|
      next unless r['model'] == model && r['version'] == version
      next unless r['source'].to_s.match?(%r{\Ahttps://(?:[a-z0-9-]+\.)*cisco\.com/}i)
      next unless [true, false].include?(r['supported'])

      begin
        current = (Date.iso8601(r.fetch('verified_on').to_s)..Date.iso8601(r.fetch('valid_until').to_s)).cover?(today)
      rescue Date::Error, KeyError
        current = false
      end
      [r['supported']] if current
    end.flatten.uniq
    decisions.first if decisions.length == 1
  end

  def aaa_endpoints(config, protocol, group)
    all_servers = config.sections(/\A#{protocol} server \S+/).to_h do |server|
      [server.args[2], server.lines.filter_map { |line| line[/\Aaddress ipv[46] (\S+)/, 1] }]
    end
    if group == 'radius' || group == 'tacacs+'
      legacy = config.lines.filter_map { |line| line[/\A#{protocol}-server host (\S+)/, 1] }
      return (all_servers.values.flatten + legacy).map { |host| endpoint(host) }.uniq
    end

    named = config.section(/\Aaaa group server #{Regexp.escape(protocol == 'tacacs' ? 'tacacs+' : protocol)} #{Regexp.escape(group)}\z/)
    return [] unless named

    named.lines.flat_map do |line|
      case line
      when /\Aserver name (\S+)/ then all_servers.fetch(Regexp.last_match(1), [])
      when /\Aserver-private (\S+)/ then [Regexp.last_match(1)]
      when /\Aserver (\S+)/
        host = Regexp.last_match(1)
        declared = all_servers.values.flatten + config.lines.filter_map { |entry| entry[/\A#{protocol}-server host (\S+)/, 1] }
        declared.include?(host) ? [host] : []
      else []
      end
    end.map { |host| endpoint(host) }.uniq
  end

  def redundant_login?(config, methods, minimum)
    return false if methods.include?('none')

    groups = []
    methods.each_slice(2) do |keyword, group|
      break unless keyword == 'group' && group

      groups << group
    end
    hosts = groups.flat_map do |group|
      case group
      when 'radius' then aaa_endpoints(config, 'radius', group)
      when 'tacacs+' then aaa_endpoints(config, 'tacacs', group)
      else aaa_endpoints(config, 'radius', group) + aaa_endpoints(config, 'tacacs', group)
      end
    end
    groups.any? && hosts.uniq.length >= minimum
  end

  def backup_issue(config)
    return 'The global file prompt quiet setting is missing.' unless config.has_line?('file prompt quiet')

    triggered = config.sections('event manager applet').select do |applet|
      applet.lines.any? { |line| line.match?(/\Aevent syslog (?:.* )?pattern "?\^?%SYS-5-CONFIG_I(?=[:".\s]|\z)/) }
    end
    return 'No EEM applet is triggered by the configuration-change syslog message.' if triggered.empty?

    copy_issues = triggered.flat_map do |applet|
      bypass = applet.line.match?(/\bauthorization bypass\b/) || applet.include?('authorization bypass')
      actions = applet.lines.grep(/\Aaction \S+ cli command "copy (?:system:)?running-config /)
      actions.map do |line|
        copy = line.match(%r{\Aaction \S+ cli command "copy (?:system:)?running-config (?:scp|sftp)://[\w.%-]+@(\[[\da-f:]+\]|[\w.-]+)(?::\d+)?/[^"\s]+"\z}i)
        next 'The applet that copies the running configuration lacks authorization bypass.' unless bypass
        next 'The backup copy must use SCP or SFTP with a username and no embedded password.' unless copy

        'The backup destination is the switch itself.' unless remote_host?(config, copy[1].delete('[]'))
      end
    end
    return 'No configuration-change applet copies the running configuration.' if copy_issues.empty?

    copy_issues.compact.first
  end

  def remote_host?(config, host)
    name = endpoint(host)
    return false if name == 'localhost' || name == config.value_of('hostname').to_s.downcase

    begin
      return false if IPAddr.new(name).loopback?
    rescue IPAddr::InvalidAddressError
      return true
    end
    config.sections('interface').none? do |interface|
      interface.lines.any? do |line|
        address = line[/\A(?:ip|ipv6) address ([\d.a-f:]+)(?:\/\d+)?(?:\s|\z)/i, 1]
        address && endpoint(address) == name
      end
    end
  end

  def certificate_inventory(output)
    return [] if output.strip.empty? || output.strip.match?(/\A(?:%\s*)?No (?:PKI |public key )?certificates?(?: (?:found|configured|installed|available))?\.?\z/i)

    blocks = output.split(/^(?=(?:CA |RA (?:Signature|KeyEncipherment) |Router Self-Signed )?Certificate\s*$)/i)
    certs = blocks.filter_map do |block|
      next unless block.match?(/^\s*(?:CA |RA (?:Signature|KeyEncipherment) |Router Self-Signed )?Certificate\s*$/i)

      issuer = block[/^\s*Issuer:[ \t]*([^\r\n]*(?:\r?\n[ \t]+[\w.]+\s*=.*)*)/i, 1].to_s.lines.map(&:strip).reject(&:empty?).join(', ')
      trusts = block[/^\s*Associated Trustpoints?:[ \t]*([^\r\n]+)/i, 1].to_s.split
      raise 'Incomplete certificate issuer or trustpoint evidence' if issuer.empty? || trusts.empty?

      [issuer, trusts]
    end
    raise 'Unrecognized certificate inventory' if certs.empty?

    certs
  end
end
