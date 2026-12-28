# GharBase example templates (relations)

Task 22, upgraded in Task 133 (Wave 17); coaching + salon added in
Task 152 (Wave 19), restaurant-dhaba + tailor in Task 158 (Wave 20),
gym + repair-shop in Task 166 (Wave 21), library + tuition-home in
Task 173 (Wave 22), pharmacy-safe + bakery in Task 184 (Wave 23),
jewellery-safe + hardware-store in Task 191 (Wave 24),
mobile-recharge-shop + courier-safe in Task 197 (Wave 25),
optical-safe + printing-press in Task 207 (Wave 26),
laundry + car-wash in Task 214 (Wave 27),
pet-shop-safe + florist in Task 220 (Wave 28),
stationery-shop + furniture-shop + toy-shop-safe + shoe-store
in Task 238 (Wave 30),
clothing-store + sports-shop + gift-shop + electronics-safe
in Task 244 (Wave 31),
cycle-shop + book-shop + utensils-shop + paint-shop
in Task 262 (Wave 33),
bag-shop + watch-shop-safe + bedding-shop + pooja-samagri-shop
in Task 268 (Wave 34), curtain-shop + carpet-shop +
helmet-shop-safe + musical-shop-safe in Task 279 (Wave 35),
tile-shop + plywood-shop + glass-shop-safe + crockery-shop
in Task 286 (Wave 36), mithai-shop + dairy-shop-safe +
tent-shop + sanitary-shop in Task 292 (Wave 37),
chai-stall + juice-shop-safe + photo-studio-safe +
computer-shop-safe in Task 303 (Wave 38),
dry-fruit-shop + namkeen-shop + icecream-shop-safe +
key-making-shop-safe in Task 334 (Wave 42),
bangle-shop + agarbatti-shop + plastic-goods-shop +
umbrella-shop-safe in Task 353 (Wave 44),
masala-shop + candle-shop-safe + yarn-shop +
earthen-pot-shop in Task 369 (Wave 46),
papad-shop + pickle-shop-safe + balloon-shop +
basket-shop in Task 378 (Wave 47),
kite-shop + soap-shop-safe + towel-shop +
rope-shop in Task 394 (Wave 49).
Seventy-eight ready-to-load templates with
fake, clearly-labelled seed data and Hindi guides. Nothing here is
published; these are local files for boss verification.

| Template | Tables | Who can see what |
|---|---|---|
| `kirana-dukaan/` | products, grahak, stock→products, udhaar_khata→grahak, orders→grahak | products public-read/admin-write; grahak + orders member + owner-only; stock + udhaar admin-only |
| `school/` | school_classes, school_students→school_classes, school_student_sampark→school_students, attendance→school_students, fees→school_students | class/student directory member-read/admin-write; guardian contact + fees admin-only; attendance member + owner-only; **nothing public** |
| `ngo/` | donors, donations→donors, volunteers | donors + donations admin-only; volunteers member + owner-only |
| `school-attendance/` | class_groups, students→class_groups, attendance_register→students, leave_requests→students | class/student directory member-read/admin-write; attendance member + owner-only; leave admin-only; **nothing public** |
| `ngo-donor-register/` | donor_register, donation_receipts→donor_register, donor_followups→donor_register | all admin-only (followups reference the private register); **nothing public** |
| `clinic-appointment/` | clinic_services, doctor_sessions, patients, appointments→patients/services/sessions, followup_reminders→appointments | services public-read/admin-write; sessions member-read/admin-write; patients + appointments + reminders admin-only |
| `coaching-institute/` | coaching_courses, coaching_batches→courses, coaching_students, coaching_student_sampark→students, coaching_enrolments→students/batches, coaching_fee_payments→enrolments, coaching_attendance→students/batches | courses public-read/admin-write; batches + student directory member-read/admin-write; contact + enrolments + fees admin-only; attendance member + owner-only |
| `salon/` | salon_services, salon_staff, salon_customers, salon_appointments→customers/services/staff, salon_bills→appointments | services public-read/admin-write; staff member-read/admin-write; customers + appointments + bills admin-only |
| `restaurant-dhaba/` | dhaba_menu, dhaba_tables, dhaba_customers, dhaba_orders→customers/tables, dhaba_order_items→orders/menu | menu public-read/admin-write; tables member-read/admin-write; customers + orders + items admin-only |
| `tailor/` | tailor_services, tailor_customers, tailor_orders→customers/services, tailor_measurements→customers | services public-read/admin-write; customers + orders + body measurements admin-only |
| `gym/` | gym_plans, gym_trainers, gym_members, gym_memberships→members/plans, gym_payments→memberships, gym_visits→members | plans public-read/admin-write; trainers member-read/admin-write; members + memberships + payments + visits admin-only |
| `repair-shop/` | repair_services, repair_technicians, repair_customers, repair_jobs→customers/services/technicians, repair_payments→jobs | services public-read/admin-write; technicians member-read/admin-write; customers + jobs + payments admin-only |
| `library/` | lib_categories, lib_books→categories, lib_members, lib_loans→members/books, lib_fines→loans | books public-read/admin-write; categories member-read/admin-write; members + loans + fines admin-only |
| `tuition-home/` | tuition_subjects, tuition_students, tuition_enrolments→students/subjects, tuition_fees→enrolments, tuition_attendance→enrolments | subjects public-read/admin-write; students + enrolments + fees + attendance admin-only |
| `pharmacy-safe/` | pharm_categories, pharm_products→categories, pharm_suppliers, pharm_batches→products/suppliers, pharm_stock_moves→batches, pharm_counter_sales | categories + products member-read/admin-write (**nothing public**); suppliers + batches + stock moves + counter totals admin-only; **no customer/prescription/medical data by design** |
| `bakery/` | bakery_items, bakery_customers, bakery_orders→customers, bakery_order_items→orders/items, bakery_production→items, bakery_ingredients | items public-read/admin-write; production + ingredients member-read/admin-write; customers + orders + order items admin-only |
| `jewellery-safe/` | jew_categories, jew_designs→categories, jew_suppliers, jew_stock_items→designs/suppliers, jew_stock_moves→stock_items, jew_counter_sales | categories + designs member-read/admin-write (**nothing public**); suppliers + own stock + moves + counter totals admin-only; **no customer table, no customer gold custody/repair/old-gold/pawn record by design** |
| `hardware-store/` | hw_products, hw_suppliers, hw_stock→products/suppliers, hw_customers, hw_orders→customers, hw_order_items→orders/products | products public-read/admin-write; suppliers + stock + customers + orders + order items admin-only |
| `mobile-recharge-shop/` | rch_services, rch_operators, rch_distributors, rch_balances→operators/distributors, rch_counter_sales→services, rch_accessory_stock→distributors | services public-read/admin-write; operators member-read/admin-write; distributors + balances + counter totals + accessory stock admin-only; **no customer table, no customer mobile number/OTP/PIN/bank/money-transfer record by design** |
| `courier-safe/` | cour_services, cour_branches, cour_partners, cour_bookings→services/branches, cour_tracking_moves→bookings/branches, cour_counter_sales | services public-read/admin-write; branches member-read/admin-write; partners + bookings + tracking + counter totals admin-only; **no sender/receiver name, phone, address, parcel contents, declared value or COD record by design** |
| `optical-safe/` | opt_categories, opt_frames→categories, opt_suppliers, opt_stock→frames/suppliers, opt_lab_jobs→frames, opt_counter_sales | frames public-read/admin-write; categories member-read/admin-write; suppliers + stock + lab jobs + counter totals admin-only; **no customer table, no eye prescription/medical record by design** |
| `printing-press/` | print_services, print_machines, print_suppliers, print_materials→suppliers, print_jobs→services/machines, print_counter_sales | services public-read/admin-write; machines member-read/admin-write; suppliers + materials + jobs + counter totals admin-only; **no customer table, no print file/content record by design** |
| `laundry/` | laundry_services, laundry_machines, laundry_suppliers, laundry_materials→suppliers, laundry_jobs→services/machines, laundry_counter_sales | services public-read/admin-write; machines member-read/admin-write; suppliers + materials + jobs + counter totals admin-only; **no customer table, no customer name/phone/address record by design** |
| `car-wash/` | carwash_services, carwash_bays, carwash_suppliers, carwash_materials→suppliers, carwash_jobs→services/bays, carwash_counter_sales | services public-read/admin-write; bays member-read/admin-write; suppliers + materials + jobs + counter totals admin-only; **no customer table, no customer name/phone/vehicle-number record by design** |
| `pet-shop-safe/` | pet_categories, pet_products→categories, pet_suppliers, pet_stock→products/suppliers, pet_stock_moves→stock, pet_counter_sales | products public-read/admin-write; categories member-read/admin-write; suppliers + stock + stock moves + counter totals admin-only; **no customer table, no live-animal sale/breeding/treatment/vaccination record by design** |
| `florist/` | flor_categories, flor_items→categories, flor_suppliers, flor_stock→items/suppliers, flor_jobs→items, flor_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address/message-card record by design** |
| `stationery-shop/` | stat_categories, stat_items→categories, stat_suppliers, stat_stock→items/suppliers, stat_jobs→items, stat_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or child/school record by design** |
| `furniture-shop/` | furn_categories, furn_items→categories, furn_suppliers, furn_stock→items/suppliers, furn_jobs→items, furn_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or home layout record by design** |
| `toy-shop-safe/` | toy_categories, toy_items→categories, toy_suppliers, toy_stock→items/suppliers, toy_jobs→items, toy_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer/child name/age/phone/address/school record by design** |
| `shoe-store/` | shoe_categories, shoe_items→categories, shoe_suppliers, shoe_stock→items/suppliers, shoe_jobs→items, shoe_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or foot measurement record by design** |
| `clothing-store/` | cloth_categories, cloth_items→categories, cloth_suppliers, cloth_stock→items/suppliers, cloth_jobs→items, cloth_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or body measurement record by design** |
| `sports-shop/` | sport_categories, sport_items→categories, sport_suppliers, sport_stock→items/suppliers, sport_jobs→items, sport_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer/child name/age/phone/address/school/health record by design** |
| `gift-shop/` | gift_categories, gift_items→categories, gift_suppliers, gift_stock→items/suppliers, gift_jobs→items, gift_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer/recipient name/phone/address/message-card record by design** |
| `electronics-safe/` | elec_categories, elec_items→categories, elec_suppliers, elec_stock→items/suppliers, elec_jobs→items, elec_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or device IMEI/serial/account record by design** |
| `cycle-shop/` | cycle_categories, cycle_items→categories, cycle_suppliers, cycle_stock→items/suppliers, cycle_jobs→items, cycle_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or cycle frame-number record by design** |
| `book-shop/` | bkshop_categories, bkshop_items→categories, bkshop_suppliers, bkshop_stock→items/suppliers, bkshop_jobs→items, bkshop_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer/child name/age/phone/address/school record by design** |
| `utensils-shop/` | utensil_categories, utensil_items→categories, utensil_suppliers, utensil_stock→items/suppliers, utensil_jobs→items, utensil_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address record by design** |
| `paint-shop/` | paint_categories, paint_items→categories, paint_suppliers, paint_stock→items/suppliers, paint_jobs→items, paint_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or home layout record by design** |
| `bag-shop/` | bag_categories, bag_items→categories, bag_suppliers, bag_stock→items/suppliers, bag_jobs→items, bag_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer/child name/phone/address/school record by design** |
| `watch-shop-safe/` | watch_categories, watch_items→categories, watch_suppliers, watch_stock→items/suppliers, watch_jobs→items, watch_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or watch serial-number record by design** |
| `bedding-shop/` | bedshop_categories, bedshop_items→categories, bedshop_suppliers, bedshop_stock→items/suppliers, bedshop_jobs→items, bedshop_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address, home layout or body measurement record by design** |
| `pooja-samagri-shop/` | pooja_categories, pooja_items→categories, pooja_suppliers, pooja_stock→items/suppliers, pooja_jobs→items, pooja_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or belief/ritual-purpose record by design** |
| `curtain-shop/` | curt_categories, curt_items→categories, curt_suppliers, curt_stock→items/suppliers, curt_jobs→items, curt_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or home layout/window measurement record by design** |
| `carpet-shop/` | carpet_categories, carpet_items→categories, carpet_suppliers, carpet_stock→items/suppliers, carpet_jobs→items, carpet_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or home layout/room measurement record by design** |
| `helmet-shop-safe/` | helmet_categories, helmet_items→categories, helmet_suppliers, helmet_stock→items/suppliers, helmet_jobs→items, helmet_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address, head measurement, health or vehicle-number record by design** |
| `musical-shop-safe/` | music_categories, music_items→categories, music_suppliers, music_stock→items/suppliers, music_jobs→items, music_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or instrument serial-number record by design** |
| `tile-shop/` | tile_categories, tile_items→categories, tile_suppliers, tile_stock→items/suppliers, tile_jobs→items, tile_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or home layout/room measurement record by design** |
| `plywood-shop/` | ply_categories, ply_items→categories, ply_suppliers, ply_stock→items/suppliers, ply_jobs→items, ply_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or home layout/furniture measurement record by design** |
| `glass-shop-safe/` | glass_categories, glass_items→categories, glass_suppliers, glass_stock→items/suppliers, glass_jobs→items, glass_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or home layout/window measurement record by design** |
| `crockery-shop/` | crock_categories, crock_items→categories, crock_suppliers, crock_stock→items/suppliers, crock_jobs→items, crock_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or event/guest record record by design** |
| `mithai-shop/` | mithai_categories, mithai_items→categories, mithai_suppliers, mithai_stock→items/suppliers, mithai_jobs→items, mithai_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `dairy-shop-safe/` | dairy_categories, dairy_items→categories, dairy_suppliers, dairy_stock→items/suppliers, dairy_jobs→items, dairy_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/child-feeding record by design** |
| `tent-shop/` | tent_categories, tent_items→categories, tent_suppliers, tent_stock→items/suppliers, tent_jobs→items, tent_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or event/venue/guest record by design** |
| `sanitary-shop/` | sanitary_categories, sanitary_items→categories, sanitary_suppliers, sanitary_stock→items/suppliers, sanitary_jobs→items, sanitary_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or home layout/measurement record by design** |
| `chai-stall/` | chai_categories, chai_items→categories, chai_suppliers, chai_stock→items/suppliers, chai_jobs→items, chai_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `juice-shop-safe/` | juice_categories, juice_items→categories, juice_suppliers, juice_stock→items/suppliers, juice_jobs→items, juice_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `photo-studio-safe/` | photo_categories, photo_items→categories, photo_suppliers, photo_stock→items/suppliers, photo_jobs→items, photo_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or photo/face/identity record by design** |
| `computer-shop-safe/` | comp_categories, comp_items→categories, comp_suppliers, comp_stock→items/suppliers, comp_jobs→items, comp_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or serial-number/password/data record by design** |

| `dry-fruit-shop/` | dryfruit_categories, dryfruit_items→categories, dryfruit_suppliers, dryfruit_stock→items/suppliers, dryfruit_jobs→items, dryfruit_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `namkeen-shop/` | namkeen_categories, namkeen_items→categories, namkeen_suppliers, namkeen_stock→items/suppliers, namkeen_jobs→items, namkeen_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `icecream-shop-safe/` | icecream_categories, icecream_items→categories, icecream_suppliers, icecream_stock→items/suppliers, icecream_jobs→items, icecream_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `key-making-shop-safe/` | keymake_categories, keymake_items→categories, keymake_suppliers, keymake_stock→items/suppliers, keymake_jobs→items, keymake_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or lock-location or key/lock identity record by design** |
| `bangle-shop/` | bangle_categories, bangle_items→categories, bangle_suppliers, bangle_stock→items/suppliers, bangle_jobs→items, bangle_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or wrist-size record by design** |
| `agarbatti-shop/` | agarbatti_categories, agarbatti_items→categories, agarbatti_suppliers, agarbatti_stock→items/suppliers, agarbatti_jobs→items, agarbatti_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or religious-belief record by design** |
| `plastic-goods-shop/` | plasticgoods_categories, plasticgoods_items→categories, plasticgoods_suppliers, plasticgoods_stock→items/suppliers, plasticgoods_jobs→items, plasticgoods_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or household record by design** |
| `umbrella-shop-safe/` | umbrella_categories, umbrella_items→categories, umbrella_suppliers, umbrella_stock→items/suppliers, umbrella_jobs→items, umbrella_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or travel/whereabouts record by design** |
| `masala-shop/` | masala_categories, masala_items→categories, masala_suppliers, masala_stock→items/suppliers, masala_jobs→items, masala_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `candle-shop-safe/` | candle_categories, candle_items→categories, candle_suppliers, candle_stock→items/suppliers, candle_jobs→items, candle_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or religious-belief record by design** |
| `yarn-shop/` | yarn_categories, yarn_items→categories, yarn_suppliers, yarn_stock→items/suppliers, yarn_jobs→items, yarn_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or body-measurement record by design** |
| `earthen-pot-shop/` | mitti_categories, mitti_items→categories, mitti_suppliers, mitti_stock→items/suppliers, mitti_jobs→items, mitti_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or household record by design** |
| `papad-shop/` | papad_categories, papad_items→categories, papad_suppliers, papad_stock→items/suppliers, papad_jobs→items, papad_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `pickle-shop-safe/` | achaar_categories, achaar_items→categories, achaar_suppliers, achaar_stock→items/suppliers, achaar_jobs→items, achaar_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/dietary record by design** |
| `balloon-shop/` | balloon_categories, balloon_items→categories, balloon_suppliers, balloon_stock→items/suppliers, balloon_jobs→items, balloon_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or child/event/guest record by design** |
| `basket-shop/` | tokri_categories, tokri_items→categories, tokri_suppliers, tokri_stock→items/suppliers, tokri_jobs→items, tokri_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or household record by design** |
| `kite-shop/` | patang_categories, patang_items→categories, patang_suppliers, patang_stock→items/suppliers, patang_jobs→items, patang_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or child/event/guest record by design** |
| `soap-shop-safe/` | sabun_categories, sabun_items→categories, sabun_suppliers, sabun_stock→items/suppliers, sabun_jobs→items, sabun_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or health/allergy/skin record by design** |
| `towel-shop/` | gamchha_categories, gamchha_items→categories, gamchha_suppliers, gamchha_stock→items/suppliers, gamchha_jobs→items, gamchha_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or household/body-measurement record by design** |
| `rope-shop/` | rassi_categories, rassi_items→categories, rassi_suppliers, rassi_stock→items/suppliers, rassi_jobs→items, rassi_counter_sales | items public-read/admin-write; categories member-read/admin-write; suppliers + stock + orders + counter totals admin-only; **no customer table, no customer name/phone/address or household record by design** |

Each template directory holds:

- `schema.json` — tables with TableAPI column definitions, in load order
  (master tables before the child tables that reference them). Column
  objects carry **only** `Column` keys, so a loader can pass them straight
  to `TableAPI.create_table(name, table["columns"], admin)` and then apply
  `table["permissions"]` via `set_permissions(...)`. Types are
  `text | int | real | bool | datetime | json | reference`; a reference
  column adds `references` (target table) and `on_delete`
  (`restrict` everywhere here — a referenced master row cannot be
  deleted; no cascade). Rules are `admin | member | public`. Hindi labels (`labels_hi`), `allowed_values`
  (advisory, for dashboard dropdowns later), `sensitivity`
  (`public-catalogue | internal | sensitive`) and a Hindi
  `permission_reason_hi` sit at table level.
- `seed.json` — demo rows, `fake_data: true` with Hindi + English notices.
  Names carry "(Demo)", phones are `90000000xx`, emails `@example.com`.
  Delete before real use.
- `GUIDE-hi.md` — Hindi guide: kiske liye hai, kaise setup karein,
  privacy notes, honest limits.

Design rules across all forty-two:

- **Deny-by-default.** Every table starts admin-only in Task 12; a template
  only opens a table where there is a real reason, and says why in Hindi.
- **No public-write anywhere.** No sensitive/internal table is public-read.
  The only public tables are the kirana product catalogue, the
  clinic service fee list, the coaching course list, the salon
  price list, the dhaba menu, the tailor price list, the gym plan
  list, the repair price list, the library book list and the
  tuition subject/fee list, the bakery item list, the
hardware product list, the recharge service list and the
courier service list, the
optical frame list, the printing service list, the
laundry service list, the car-wash service list, the
pet-supply product list, the florist item list, the
stationery, furniture, toy, shoe, clothing, sports, gift, electronics, cycle, book, utensils, paint, bag, watch, bedding, pooja-samagri, chai, juice, photo-studio and computer item lists (all admin-write,
  `owner_only: false`, no cost price,
  no personal data).
- **Owner-only where it fits:** customer orders, teacher attendance,
  volunteer self-profile. Where owner-only cannot express the need
  (customer viewing own udhaar, guardian viewing own fee receipt), the
  table stays admin-only and the guide says so — opening it would leak
  everyone else's rows.
- **Money is integer paise** (`price_paise`), never float.
- **Relations, permission-shaped:** child rows link by reference, never by
  re-typed code/name/phone. Where a member must pick a master row, the
  master is split: a minimal directory the member may read (student
  name/class) or their own profile (`grahak`, owner-only), with contact
  details in a separate admin-only table. Where no safe split exists
  (clinic reminders, donor follow-ups), the child table is admin-only —
  a reference must never become a way to read a private master list.
- **Sensitive columns absent:** no Aadhaar/PAN, diagnosis/medicine,
  bank/card, password/OTP, date-of-birth, home-address, blood or
  insurance columns anywhere — the validator rejects them by name.
  Operational phone/email stays only in sensitive admin/owner-only
  tables.

## Boss verification

From the repo root (skip `cd templates` if already in this folder):

```bash
cd templates
python3 validate_templates.py
```

The validator (stdlib only) checks JSON parsing, identifier/type rules,
permission safety (incl. personal-data columns forcing `sensitive`),
forbidden sensitive columns, reference targets/order/on_delete,
seed-vs-schema matching (required, strict types, allowed values,
uniqueness, fake labelling, seed references pointing at real seed rows),
then **loads each template into the repo's real
`gharbase.table_api.TableAPI`** (in-memory, schema order), inserts the
seed as admin, and probes that anonymous actors are refused on
non-public tables, can read the public catalogue, a member sees zero
admin-owned rows on owner-only member tables, every reference picker
resolves, a bogus reference is refused, and a referenced master row
cannot be deleted. Self-tests confirm tampered templates (public
read/write on a sensitive table, bogus reference target, dangling seed
reference, forbidden column) are rejected. Exit code 0 = all valid.
