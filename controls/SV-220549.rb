# frozen_string_literal: true

control 'SV-220549' do
  title 'The Cisco switch must be configured to synchronize its clock with the primary and secondary time sources using redundant authoritative time sources.'
  desc 'The loss of connectivity to a particular authoritative time source will result in the loss of time synchronization (free-run mode) and increasingly inaccurate time stamps on audit events and other functions.

Multiple time sources provide redundancy by including a secondary source. Time synchronization is usually a hierarchy; clients synchronize time to a local source while that source synchronizes its time to a more accurate source. The network device must utilize an authoritative time server and/or be configured to use redundant authoritative time sources. This requirement is related to the comparison done in CCI-001891.

DOD-approved solutions consist of a combination of a primary and secondary time source using a combination or multiple instances of the following: a time server designated for the appropriate DOD network (NIPRNet/SIPRNet); United States Naval Observatory (USNO) time servers; and/or the Global Positioning System (GPS). The secondary time source must be located in a different geographic region than the primary time source.'
  desc 'check', 'Review the Cisco switch configuration to verify that it is compliant with this requirement as shown in the configuration example below:

ntp server x.x.x.x
ntp server y.y.y.y

If the Cisco switch is not configured to synchronize its clock with redundant authoritative time sources, this is a finding.'
  desc 'fix', 'Configure the Cisco switch to synchronize its clock with redundant authoritative time sources as shown in the example below:

SW2(config)#ntp server x.x.x.x
SW2(config)#ntp server y.y.y.y'
  impact 0.5
  tag check_id: 'C-22264r508591_chk'
  tag severity: 'medium'
  tag gid: 'V-220549'
  tag rid: 'SV-220549r991924_rule'
  tag stig_id: 'CISC-ND-001030'
  tag gtitle: 'SRG-APP-000373-NDM-000298'
  tag fix_id: 'F-22253r508592_fix'
  tag 'documentable'
  tag legacy: ['SV-110553', 'V-101449']
  tag cci: ['CCI-001889', 'CCI-001890', 'CCI-004928', 'CCI-004922', 'CCI-004923']
  tag nist: ['AU-8 b', 'AU-8 b', 'SC-45 (2) (a)', 'SC-45', 'SC-45 (1) (a)']

  evidence = ndm_evidence
  minimum = input('minimum_ntp_sources')
  sites = input('ntp_authoritative_sites')
  describe 'Redundant authoritative NTP sources' do
    it 'uses distinct approved sources in different geographic regions' do
      hosts = NdmCrypto.ntp_sources(evidence.config.lines).map(&:first).uniq
      expect(hosts.length).to be >= minimum
      evidence.manual_review 'Supply ntp_authoritative_sites to verify authority and geographic diversity.' if sites.empty?
      regions = sites.transform_keys { |host| NdmCrypto.endpoint(host) }.values_at(*hosts)
      expect(regions.all? { |region| region.is_a?(String) && !region.strip.empty? }).to be(true), 'An NTP source lacks an approved geographic site.'
      expect(regions.map { |region| region.strip.downcase }.uniq.length).to be >= 2
    end
  end
end
