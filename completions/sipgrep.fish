# fish completion for sipgrep 3 (sn and cli modes)

function __sipgrep_mode
    set -l tokens (commandline -opc)
    for t in $tokens[2..-1]
        switch $t
            case cli
                echo cli
                return
            case sn '-*'
                break
        end
    end
    echo sn
end

function __sipgrep_sn
    test (__sipgrep_mode) = sn
end

function __sipgrep_cli
    test (__sipgrep_mode) = cli
end

function __sipgrep_devices
    echo any
    ls /sys/class/net 2>/dev/null; or ifconfig -l 2>/dev/null | string split ' '
end

complete -c sipgrep -f
complete -c sipgrep -n __fish_use_subcommand -a sn -d 'Interactive sngrep interface (default)'
complete -c sipgrep -n __fish_use_subcommand -a cli -d 'Classic grep-like sipgrep 2.x'

# sn mode
complete -c sipgrep -n __sipgrep_sn -s h -l help -d 'Usage'
complete -c sipgrep -n __sipgrep_sn -s V -l version -d 'Version information'
complete -c sipgrep -n __sipgrep_sn -s d -l device -x -a '(__sipgrep_devices)' -d 'Capture device'
complete -c sipgrep -n __sipgrep_sn -s I -l input -r -F -d 'Read a capture file'
complete -c sipgrep -n __sipgrep_sn -s O -l output -r -F -d 'Write a pcap file'
complete -c sipgrep -n __sipgrep_sn -s B -l buffer -x -d 'Capture buffer in MB'
complete -c sipgrep -n __sipgrep_sn -s c -l calls -d 'Only dialogs starting with INVITE'
complete -c sipgrep -n __sipgrep_sn -s r -l rtp -d 'Keep RTP payloads'
complete -c sipgrep -n __sipgrep_sn -s m -l media-only -d 'RTP media inspector'
complete -c sipgrep -n __sipgrep_sn -s e -l rtpengine -x -d 'RTPengine NG address'
complete -c sipgrep -n __sipgrep_sn -s P -l esp -d 'Decode SIP in ESP NULL'
complete -c sipgrep -n __sipgrep_sn -s l -l limit -x -d 'Dialog limit'
complete -c sipgrep -n __sipgrep_sn -s i -l icase -d 'Case insensitive match'
complete -c sipgrep -n __sipgrep_sn -s v -l invert -d 'Invert match'
complete -c sipgrep -n __sipgrep_sn -s N -l no-interface -d 'No interface'
complete -c sipgrep -n __sipgrep_sn -s q -l quiet -d 'Quiet with -N'
complete -c sipgrep -n __sipgrep_sn -s D -l dump-config -d 'Print configuration'
complete -c sipgrep -n __sipgrep_sn -s f -l config -r -F -d 'Configuration file'
complete -c sipgrep -n __sipgrep_sn -s F -l no-config -d 'No default configuration'
complete -c sipgrep -n __sipgrep_sn -s T -l text -r -F -d 'Text dump file'
complete -c sipgrep -n __sipgrep_sn -s R -l rotate -d 'Rotate dialogs at the limit'
complete -c sipgrep -n __sipgrep_sn -s t -l telephone-event -d 'Parse RTP telephone events'
complete -c sipgrep -n __sipgrep_sn -s H -l eep-send -x -a 'udp: tcp:' -d 'Send HEP'
complete -c sipgrep -n __sipgrep_sn -s L -l eep-listen -x -a 'udp: tcp:' -d 'Listen for HEP'
complete -c sipgrep -n __sipgrep_sn -s E -l eep-parse -d 'Decode HEP in captured traffic'
complete -c sipgrep -n __sipgrep_sn -s k -l keyfile -r -F -d 'RSA private key for TLS'
complete -c sipgrep -n __sipgrep_sn -l keylog -r -F -d 'TLS key log file'
complete -c sipgrep -n __sipgrep_sn -l no-rtp -d "Don't parse RTP"
complete -c sipgrep -n __sipgrep_sn -l output-size -x -d 'Rotate -O at this size'
complete -c sipgrep -n __sipgrep_sn -l output-files -x -d 'Keep this many -O files'
complete -c sipgrep -n __sipgrep_sn -l text-sort -d '-T in time order'

# cli mode
complete -c sipgrep -n __sipgrep_cli -s h -d 'Usage'
complete -c sipgrep -n __sipgrep_cli -s V -d 'Version'
complete -c sipgrep -n __sipgrep_cli -s I -r -F -d 'Read a capture file'
complete -c sipgrep -n __sipgrep_cli -s O -r -F -d 'Write matched packets'
complete -c sipgrep -n __sipgrep_cli -s F -r -F -d 'BPF filter file'
complete -c sipgrep -n __sipgrep_cli -s d -x -a '(__sipgrep_devices)' -d 'Capture device'
complete -c sipgrep -n __sipgrep_cli -s i -d 'Ignore case'
complete -c sipgrep -n __sipgrep_cli -s v -d 'Invert match'
complete -c sipgrep -n __sipgrep_cli -s w -d 'Word match'
complete -c sipgrep -n __sipgrep_cli -s M -d 'Single-line match'
complete -c sipgrep -n __sipgrep_cli -s m -d "Don't follow dialogs"
complete -c sipgrep -n __sipgrep_cli -s f -x -d 'From user'
complete -c sipgrep -n __sipgrep_cli -s t -x -d 'To user'
complete -c sipgrep -n __sipgrep_cli -s c -x -d 'Contact user'
complete -c sipgrep -n __sipgrep_cli -s C -d 'No colours'
complete -c sipgrep -n __sipgrep_cli -s n -x -d 'Stop after num packets'
complete -c sipgrep -n __sipgrep_cli -s A -x -d 'Packets after a match'
complete -c sipgrep -n __sipgrep_cli -s s -x -d 'Snap length'
complete -c sipgrep -n __sipgrep_cli -s S -x -d 'Printed length'
complete -c sipgrep -n __sipgrep_cli -s T -d 'Delta timestamps'
complete -c sipgrep -n __sipgrep_cli -s N -d 'Show protocol'
complete -c sipgrep -n __sipgrep_cli -s G -d 'Dialog report'
complete -c sipgrep -n __sipgrep_cli -s g -d "Don't clean up dialogs"
complete -c sipgrep -n __sipgrep_cli -s z -x -d 'Statistics every N seconds'
complete -c sipgrep -n __sipgrep_cli -s q -x -a 'duration: filesize:' -d 'Auto stop'
complete -c sipgrep -n __sipgrep_cli -s Q -x -a 'duration: filesize:' -d 'Split -O'
complete -c sipgrep -n __sipgrep_cli -s D -d 'Replay with timing'
complete -c sipgrep -n __sipgrep_cli -s P -x -d 'SIP port range'
complete -c sipgrep -n __sipgrep_cli -s H -x -a 'udp: tcp:' -d 'Send HEP'
complete -c sipgrep -n __sipgrep_cli -s L -x -a 'udp: tcp:' -d 'Listen for HEP'
complete -c sipgrep -n __sipgrep_cli -s J -d 'Stop friendly-scanner'
complete -c sipgrep -n __sipgrep_cli -s j -x -d 'Stop scanners with this User-Agent'
complete -c sipgrep -n __sipgrep_cli -s e -d 'Show empty packets'
complete -c sipgrep -n __sipgrep_cli -s x -d "Don't report bad packets"
