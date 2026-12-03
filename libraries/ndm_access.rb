# frozen_string_literal: true

require 'ipaddr'

# Checks that need to follow references between MITRE running-config sections.
module ::NdmAccess
  ARCHIVE_LOGGING_REQUIRED = 'The archive log config section lacks logging enable.'

  module_function

  def archive_logging?(config)
    config.section(/^archive$/)&.find(/^log config$/)&.include?('logging enable') == true
  end

  def active_vty(config)
    config.sections(/^line vty /).reject { |line| line.include?('transport input none') || line.include?('no exec') }
  end

  def line_label(line)
    line.line[/\Aline (?:vty|con|console) \d+(?: \d+)?\b/] || 'management line'
  end

  def insecure_vty_transports(lines)
    lines.filter_map do |line|
      insecure = line.value_of('transport input').to_s.split & %w[all rlogin telnet]
      "#{line_label(line)} permits #{insecure.join(', ')}" unless insecure.empty?
    end
  end

  def file_privilege(config)
    level = config.value_of('file privilege') || '15'
    level.match?(/\A\d+\z/) ? level : 'unrecognized'
  end

  def persistent_or_unavailable?(evidence)
    evidence.config.has_line?(/^logging persistent(?: |$)/)
  rescue StandardError
    # Let the example report the collection error instead of turning it into an exemption.
    true
  end

  def acl_entries(config, name, ipv6: false)
    heading = ipv6 ? /^ipv6 access-list #{Regexp.escape(name)}$/ : /^ip access-list (?:standard|extended) #{Regexp.escape(name)}$/
    section = config.section(heading)
    if section
      lines = section.lines
    elsif !ipv6 && name.match?(/\A\d+\z/)
      prefix = "access-list #{name} "
      lines = config.lines.filter_map { |line| line.delete_prefix(prefix) if line.start_with?(prefix) }
    end
    return if !lines || lines.empty?

    lines.map { |line| line.sub(/\A\d+\s+/, '') }.reject { |line| line.start_with?('remark ') }
  end

  def interface_acl_issues(config)
    config.sections(/^interface /).flat_map do |interface|
      interface.lines.filter_map do |line|
        binding = line.match(/\A(ip access-group|ipv6 traffic-filter) (\S+) (in|out)(?: |\z)/)
        next unless binding

        entries = acl_entries(config, binding[2], ipv6: binding[1].start_with?('ipv6'))
        label = "#{interface.args[1]} #{binding[3]}bound ACL #{binding[2]}"
        next "#{label} has no configured entries" unless entries

        "#{label} has a deny without log-input" if entries.grep(/^deny /).any? { |entry| !entry.split.include?('log-input') }
      end
    end
  end

  # Convert a source operand into an inclusive address interval. Non-contiguous
  # wildcard masks and object-groups require assessor review.
  def source_interval(words, ipv6)
    first = words.shift
    if %w[any any4 any6].include?(first)
      return [0, (1 << (ipv6 ? 128 : 32)) - 1]
    end

    address = IPAddr.new(first == 'host' ? words.shift : first)
    return if address.ipv6? != ipv6

    if !ipv6 && first != 'host' && words.first&.match?(/\A[\d.]+\z/)
      wildcard = IPAddr.new(words.shift)
      return unless wildcard.ipv4?
      mask = wildcard.to_i
      return unless (mask & (mask + 1)).zero?

      low = address.to_i & ~mask
      return [low, low | mask]
    end
    [address.to_range.begin.to_i, address.to_range.end.to_i]
  end

  def subtract(intervals, low, high)
    intervals.flat_map do |left, right|
      next [[left, right]] if high < left || low > right

      pieces = []
      pieces << [left, low - 1] if left < low
      pieces << [high + 1, right] if high < right
      pieces
    end
  end

  # Evaluate first-match source policy. A conditional deny cannot be treated
  # as an unconditional exclusion for subsequent permits.
  def management_acl_status(entries, networks, ipv6, port)
    return :failed unless entries && !entries.empty?

    decided = []
    unknown = false
    entries.each do |entry|
      words = entry.split
      action = words.shift
      return :review unless %w[permit deny].include?(action)

      next if %w[udp icmp icmp6 igmp ospf gre esp ahp].include?(words.first)
      protocol = words.shift if %w[ip ipv6 tcp].include?(words.first)
      range = source_interval(words, ipv6)
      return :review unless range

      destination = words.shift if protocol
      words.pop if %w[log log-input].include?(words.last)
      if protocol
        return :review unless %w[any any4 any6].include?(destination)
        if protocol == 'tcp' && words.first == 'eq'
          selected = words.drop(1).map { |word| { 'ssh' => '22', 'telnet' => '23' }.fetch(word, word) }
          return :review unless selected.all? { |word| word.match?(/\A\d+\z/) }
          return :review if port.nil?
          next unless selected.include?(port)
        elsif !words.empty?
          return :review
        end
      elsif !words.empty?
        return :review
      end
      pending = decided.reduce([range]) { |ranges, bounds| subtract(ranges, *bounds) }
      next if pending.empty?

      if action == 'permit'
        if networks.empty?
          return :failed if range == [0, (1 << (ipv6 ? 128 : 32)) - 1] && decided.empty?
          unknown = true
        else
          outside = networks.select { |net| net.ipv6? == ipv6 }.reduce(pending) do |ranges, net|
            subtract(ranges, net.to_range.begin.to_i, net.to_range.end.to_i)
          end
          return :failed unless outside.empty?
        end
      end
      decided << range
    end
    unknown ? :review : :passed
  rescue IPAddr::Error, TypeError
    :review
  end

  def management_acl_results(config, allowed_networks)
    return [[], ['Verify the VTY inventory.']] if config.sections(/^line vty /).empty?

    failures = []
    reviews = []
    networks = allowed_networks.map { |cidr| IPAddr.new(cidr) }
    ipv6_enabled = config.sections(/^interface /).any? { |s| s.include?(/^ipv6 (?:address |enable$)/) }
    active_vty(config).each do |vty|
      families = [false]
      families << true if ipv6_enabled || vty.include?(/^ipv6 access-class /)
      transports = vty.value_of('transport input').to_s.split
      ports = []
      ports << '22' if transports.empty? || (transports & %w[all ssh]).any?
      ports << '23' if transports.empty? || (transports & %w[all telnet]).any?
      if (rotary = vty.value_of('rotary')) && ports.include?('22')
        ports.concat(config.lines.filter_map { |line| line[/\Aip ssh port (\d+) rotary #{Regexp.escape(rotary)}\z/, 1] })
      end
      ports << nil if ports.empty?
      families.each do |ipv6|
        prefix = ipv6 ? 'ipv6 access-class' : 'access-class'
        family = ipv6 ? 'IPv6' : 'IPv4'
        path = "#{line_label(vty)} #{family}"
        bindings = vty.lines.filter_map { |line| /\A#{prefix} (\S+) in(?: (.*))?\z/.match(line) }
        if bindings.empty?
          failures << "#{line_label(vty)} has no inbound #{family} ACL"
          next
        end

        bindings.each do |binding|
          entries = acl_entries(config, binding[1], ipv6: ipv6)
          statuses = ports.map { |port| management_acl_status(entries, networks, ipv6, port) }
          acl = "#{path} ACL #{binding[1]}"
          if statuses.include?(:failed)
            failures << (entries.to_a.empty? ? "#{acl} has no access rules" : "#{acl} permits sources outside the management networks")
          end
          reviews << "Verify approved management_networks and unresolved access rules for #{acl}." if statuses.include?(:review)
        end
        reviews << "Verify which VRFs can reach #{path}." if bindings.all? { |binding| binding[2].to_s.include?('vrfname') }
      end
    end
    [failures.uniq, reviews.uniq]
  rescue IPAddr::Error, TypeError
    raise 'management_networks must contain valid IPv4 or IPv6 addresses or CIDR networks'
  end
end
