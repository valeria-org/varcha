set pagination off
set confirm off
break *0xa0824
run
continue 5
set $n = 0
while $n < 400
  stepi
  set $n = $n + 1
  if $pc == 0xa0824
    printf "N=%d\n", $n
    set $n = 1000
  end
  if $n < 1000
    x/i $pc
  end
end
quit
